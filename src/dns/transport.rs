use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::{DNS_TIMEOUT, DnsResolver};

const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
const DOQ_ALPN: &[u8] = b"doq";

pub(super) struct SecureServer {
    host: String,
    port: u16,
}

impl SecureServer {
    pub(super) fn parse(authority: &str, quic: bool) -> Option<Self> {
        // Allow the root path for URL-style entries. A query, fragment or userinfo
        // would change the meaning of the upstream and must not be discarded.
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let authority = authority.parse::<http::uri::Authority>().ok()?;
        if authority.as_str().contains('@') {
            return None;
        }
        let raw_host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let host = match raw_host.parse::<IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => crate::route::normalize_domain(raw_host)?,
        };
        let port = if authority.as_str().len() > authority.host().len() {
            authority.port_u16()?
        } else {
            853
        };
        if port == 0 || (quic && port == 53) {
            return None;
        }
        Some(Self { host, port })
    }

    pub(super) async fn addresses(&self, dns: &DnsResolver) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = self.host.parse() {
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        dns.bootstrap(&self.host, self.port).await
    }

    pub(super) async fn query_dot(
        &self,
        dns: &DnsResolver,
        addresses: &[SocketAddr],
        query: &[u8],
    ) -> io::Result<Vec<u8>> {
        let server_name = ServerName::try_from(self.host.clone()).map_err(io::Error::other)?;
        let tcp = TcpStream::connect(addresses).await?;
        let connector = TlsConnector::from(Arc::clone(&dns.tls_config));
        let mut tls = connector.connect(server_name, tcp).await?;
        tls.write_all(&frame(query)).await?;
        tls.flush().await?;
        read_message(&mut tls).await
    }
}

pub(super) struct DoqServer {
    server: SecureServer,
    session: Mutex<Option<QuicSession>>,
}

struct QuicSession {
    _endpoint: quinn::Endpoint,
    connection: quinn::Connection,
}

impl DoqServer {
    pub(super) fn new(server: SecureServer) -> Self {
        Self {
            server,
            session: Mutex::new(None),
        }
    }

    pub(super) async fn connection(&self, dns: &DnsResolver) -> io::Result<quinn::Connection> {
        let mut session = self.session.lock().await;
        if let Some(current) = &*session
            && current.connection.close_reason().is_none()
        {
            return Ok(current.connection.clone());
        }
        let addresses = self.server.addresses(dns).await?;
        let mut config: ClientConfig = (*dns.tls_config).clone();
        config.alpn_protocols = vec![DOQ_ALPN.to_vec()];
        let config = QuicClientConfig::try_from(config).map_err(io::Error::other)?;
        let config = quinn::ClientConfig::new(Arc::new(config));
        let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no DoQ server address");
        for remote in addresses {
            let bind = if remote.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let attempt = async {
                let mut endpoint = quinn::Endpoint::client(bind.parse().unwrap())?;
                endpoint.set_default_client_config(config.clone());
                let connection = endpoint
                    .connect(remote, &self.server.host)
                    .map_err(io::Error::other)?
                    .await
                    .map_err(io::Error::other)?;
                Ok::<_, io::Error>(QuicSession {
                    _endpoint: endpoint,
                    connection,
                })
            };
            match timeout(DNS_TIMEOUT / 2, attempt).await {
                Ok(Ok(connected)) => {
                    let connection = connected.connection.clone();
                    *session = Some(connected);
                    return Ok(connection);
                }
                Ok(Err(error)) => last_error = error,
                Err(elapsed) => last_error = elapsed.into(),
            }
        }
        Err(last_error)
    }
}

pub(super) async fn query_doq(connection: &quinn::Connection, query: &[u8]) -> io::Result<Vec<u8>> {
    let (mut send, mut receive) = connection.open_bi().await.map_err(io::Error::other)?;
    send.write_all(&frame(query))
        .await
        .map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)?;
    let mut reply = receive
        .read_to_end(MAX_DNS_MESSAGE + 2)
        .await
        .map_err(io::Error::other)?;
    if reply.len() < 2 || usize::from(u16::from_be_bytes([reply[0], reply[1]])) != reply.len() - 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DoQ response length",
        ));
    }
    Ok(reply.split_off(2))
}

fn frame(query: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(2 + query.len());
    packet.extend_from_slice(&(query.len() as u16).to_be_bytes());
    packet.extend_from_slice(query);
    packet
}

async fn read_message(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let len = usize::from(reader.read_u16().await?);
    let mut response = vec![0; len];
    reader.read_exact(&mut response).await?;
    Ok(response)
}

pub(super) async fn query_doh(
    client: &reqwest::Client,
    url: &str,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let mut response = client
        .post(url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await
        .map_err(io::Error::other)?;
    if !response.status().is_success() {
        return Err(io::Error::other(format!(
            "DoH HTTP status {}",
            response.status()
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        if chunk.len() > MAX_DNS_MESSAGE - body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized DoH response",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
