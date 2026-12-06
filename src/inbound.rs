use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::route::{Router, Target};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_HEADER_LIMIT: usize = 8192;

type Client = BufReader<TcpStream>;

#[derive(Clone, Copy)]
pub enum Inbound {
    Socks5,
    HttpConnect,
}

pub async fn handle(client: TcpStream, inbound: Inbound, router: &Router) -> io::Result<()> {
    let mut client = BufReader::new(client);
    let target = match timeout(HANDSHAKE_TIMEOUT, read_target(&mut client, inbound)).await? {
        Ok(target) => target,
        Err(failure) => {
            if let Some(code) = failure.reply {
                reply(&mut client, inbound, code, None).await?;
            }
            return Err(failure.error);
        }
    };
    let connection = timeout(CONNECT_TIMEOUT, router.connect(&target)).await;
    let mut upstream = match connection.unwrap_or_else(|elapsed| Err(elapsed.into())) {
        Ok(upstream) => upstream,
        Err(error) => {
            let code = match (inbound, error.kind()) {
                (Inbound::Socks5, io::ErrorKind::PermissionDenied) => 2,
                (Inbound::Socks5, io::ErrorKind::NetworkUnreachable) => 3,
                (Inbound::Socks5, io::ErrorKind::ConnectionRefused) => 5,
                (Inbound::Socks5, _) => 4,
                (Inbound::HttpConnect, io::ErrorKind::PermissionDenied) => 403,
                (Inbound::HttpConnect, io::ErrorKind::TimedOut) => 504,
                (Inbound::HttpConnect, _) => 502,
            };
            reply(&mut client, inbound, code, None).await?;
            return Err(error);
        }
    };
    let code = match inbound {
        Inbound::Socks5 => 0,
        Inbound::HttpConnect => 200,
    };
    reply(&mut client, inbound, code, Some(upstream.local_addr()?)).await?;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

struct Failure {
    reply: Option<u16>,
    error: io::Error,
}

impl Failure {
    fn protocol(code: u16, message: &'static str) -> Self {
        Self {
            reply: Some(code),
            error: io::Error::new(io::ErrorKind::InvalidData, message),
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self { reply: None, error }
    }
}

async fn read_target(client: &mut Client, inbound: Inbound) -> Result<Target, Failure> {
    match inbound {
        Inbound::Socks5 => read_socks5(client).await,
        Inbound::HttpConnect => read_http(client).await,
    }
}

async fn read_socks5(client: &mut Client) -> Result<Target, Failure> {
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected SOCKS5 greeting").into());
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    client.read_exact(methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 255]).await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no supported SOCKS5 auth method",
        )
        .into());
    }
    client.write_all(&[5, 0]).await?;

    let mut request = [0; 4];
    client.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 {
        return Err(Failure::protocol(1, "invalid SOCKS5 request"));
    }
    if request[1] != 1 {
        return Err(Failure::protocol(7, "only SOCKS5 CONNECT is supported"));
    }
    let host = match request[3] {
        1 => {
            let mut ip = [0; 4];
            client.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let len = usize::from(client.read_u8().await?);
            let mut bytes = [0; 255];
            client.read_exact(&mut bytes[..len]).await?;
            std::str::from_utf8(&bytes[..len])
                .map_err(|_| Failure::protocol(8, "invalid SOCKS5 domain encoding"))?
                .to_owned()
        }
        4 => {
            let mut ip = [0; 16];
            client.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => return Err(Failure::protocol(8, "unsupported SOCKS5 address type")),
    };
    Target::new(&host, client.read_u16().await?)
        .map_err(|_| Failure::protocol(8, "invalid SOCKS5 destination"))
}

async fn read_http(client: &mut Client) -> Result<Target, Failure> {
    let mut request = Vec::new();
    loop {
        let remaining = (HTTP_HEADER_LIMIT - request.len()) as u64;
        if remaining == 0 {
            return Err(Failure::protocol(431, "CONNECT headers too large"));
        }
        if (&mut *client)
            .take(remaining)
            .read_until(b'\n', &mut request)
            .await?
            == 0
        {
            return Err(Failure::protocol(400, "incomplete CONNECT request"));
        }
        if request.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(&request) {
        Ok(httparse::Status::Complete(_)) => {}
        Err(httparse::Error::TooManyHeaders) => {
            return Err(Failure::protocol(431, "too many HTTP headers"));
        }
        _ => return Err(Failure::protocol(400, "malformed CONNECT request")),
    }
    if parsed.method != Some("CONNECT") {
        return Err(Failure::protocol(405, "only HTTP CONNECT is supported"));
    }
    if parsed.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("Transfer-Encoding")
            || (header.name.eq_ignore_ascii_case("Content-Length") && header.value != b"0")
    }) {
        return Err(Failure::protocol(400, "CONNECT request has a body"));
    }
    Target::from_authority(parsed.path.unwrap_or_default())
        .map_err(|_| Failure::protocol(400, "invalid CONNECT authority"))
}

async fn reply(
    client: &mut Client,
    inbound: Inbound,
    code: u16,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    match inbound {
        Inbound::Socks5 => {
            let mut response = Vec::with_capacity(22);
            response.extend_from_slice(&[5, code as u8, 0]);
            match bound {
                Some(SocketAddr::V4(address)) => {
                    response.push(1);
                    response.extend_from_slice(&address.ip().octets());
                    response.extend_from_slice(&address.port().to_be_bytes());
                }
                Some(SocketAddr::V6(address)) => {
                    response.push(4);
                    response.extend_from_slice(&address.ip().octets());
                    response.extend_from_slice(&address.port().to_be_bytes());
                }
                None => response.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]),
            }
            client.write_all(&response).await
        }
        Inbound::HttpConnect => {
            if code == 200 {
                return client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
            }
            let reason = match code {
                400 => "Bad Request",
                403 => "Forbidden",
                405 => "Method Not Allowed\r\nAllow: CONNECT",
                431 => "Request Header Fields Too Large",
                504 => "Gateway Timeout",
                _ => "Bad Gateway",
            };
            let response = format!(
                "HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            client.write_all(response.as_bytes()).await
        }
    }
}
