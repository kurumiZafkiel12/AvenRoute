use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::{Sink, Stream};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{WebSocketStream, client_async};

use crate::dns::DnsResolver;

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

tokio::task_local! {
    pub(super) static PROBE_STAGE: std::sync::Arc<std::sync::Mutex<String>>;
}

pub(super) fn stage(value: impl Into<String>) {
    let _ = PROBE_STAGE.try_with(|stage| *stage.lock().unwrap() = value.into());
}

async fn stagger<F, Fut>(addresses: Vec<std::net::SocketAddr>, dial: F) -> io::Result<TcpStream>
where
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<TcpStream>>,
{
    use futures_util::{stream::FuturesUnordered, StreamExt};
    use tokio::time::{Duration, sleep, timeout};
    let mut pending = FuturesUnordered::new();
    let mut addresses = addresses.into_iter().peekable();
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no resolved addresses for upstream");
    loop {
        if let Some(addr) = addresses.next() {
            let masked = match addr.ip() {
                std::net::IpAddr::V4(v4) => format!("{}.{}.x.x", v4.octets()[0], v4.octets()[1]),
                std::net::IpAddr::V6(v6) => format!("{:x}:…", v6.segments()[0]),
            };
            let label = format!("connecting {masked}");
            stage(label.clone());
            let dial_one = dial(addr);
            pending.push(async move {
                match timeout(Duration::from_millis(2500), dial_one).await {
                    Ok(Ok(socket)) => Ok(socket),
                    Ok(Err(e)) => Err(io::Error::new(e.kind(), format!("{label}: {e}"))),
                    Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("{label} timed out"))),
                }
            });
        }
        tokio::select! {
            result = pending.next() => match result {
                Some(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Some(Err(error)) => last = error,
                None => return Err(last),
            },
            _ = sleep(Duration::from_millis(250)), if addresses.peek().is_some() => {}
        }
    }
}

pub async fn connect_tcp(host: &str, port: u16, dns: &DnsResolver) -> io::Result<TcpStream> {
    stage("resolving <host>");
    let addresses = dns.resolve(host, port).await
        .map_err(|e| io::Error::new(e.kind(), "resolving <host> failed"))?;
    stagger(addresses, TcpStream::connect).await
}

#[tokio::test]
async fn stagger_skips_blackholed_first_address() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good = listener.local_addr().unwrap();
    let blackhole = "192.0.2.1:443".parse().unwrap();
    let start = std::time::Instant::now();
    let stream = stagger(vec![blackhole, good], |addr| async move {
        if addr == blackhole { return std::future::pending().await; }
        TcpStream::connect(addr).await
    }).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), good);
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
    println!("stagger success in {:?}", start.elapsed());
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub fn build_rustls_client_config(skip_cert_verify: bool, alpn: &[String]) -> ClientConfig {
    let mut config = if skip_cert_verify {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    config
}

#[cfg(feature = "chrome-tls")]
mod chrome;

pub(super) fn is_chrome_profile(profile: &str) -> bool {
    profile.trim().eq_ignore_ascii_case("chrome")
}

pub(super) fn chrome_profile_enabled(profile: &str) -> bool {
    cfg!(feature = "chrome-tls") && is_chrome_profile(profile)
}

pub(super) async fn wrap_profiled_tls(
    stream: BoxStream,
    sni: &str,
    skip_cert_verify: bool,
    alpn: &[String],
    profile: Option<&str>,
    http1: bool,
) -> io::Result<BoxStream> {
    if profile.is_some_and(chrome_profile_enabled) {
        #[cfg(feature = "chrome-tls")]
        {
            ServerName::try_from(sni).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {sni}"))
            })?;
            if http1 && alpn.is_empty() {
                return chrome::wrap(stream, sni, skip_cert_verify, &["http/1.1".to_owned()]).await;
            }
            return chrome::wrap(stream, sni, skip_cert_verify, alpn).await;
        }
    }
    #[cfg(not(feature = "chrome-tls"))]
    let _ = http1;
    wrap_tls(stream, sni, skip_cert_verify, alpn).await
}

pub async fn wrap_tls(
    stream: BoxStream,
    sni: &str,
    skip_cert_verify: bool,
    alpn: &[String],
) -> io::Result<BoxStream> {
    let config = build_rustls_client_config(skip_cert_verify, alpn);

    let server_name = ServerName::try_from(sni.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {sni}")))?;
    let connector = TlsConnector::from(Arc::new(config));
    let tls_stream = connector.connect(server_name, stream).await?;
    Ok(Box::new(tls_stream))
}

pub async fn wrap_ws(
    stream: BoxStream,
    host: &str,
    path: &str,
    headers: &HashMap<String, String>,
) -> io::Result<BoxStream> {
    let clean_path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let uri = format!("ws://{host}{clean_path}");
    let mut request = uri
        .into_client_request()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("WS request error: {e}")))?;

    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            tokio_tungstenite::tungstenite::http::header::HeaderName::from_bytes(k.as_bytes()),
            tokio_tungstenite::tungstenite::http::header::HeaderValue::from_str(v),
        ) {
            request.headers_mut().insert(name, val);
        }
    }

    let (ws, _) = client_async(request, stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("WS handshake failed: {e}")))?;
    Ok(Box::new(WsByteStream::new(ws)))
}

struct WsByteStream {
    inner: WebSocketStream<BoxStream>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl WsByteStream {
    fn new(inner: WebSocketStream<BoxStream>) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }
}

impl AsyncRead for WsByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_pos < self.read_buf.len() {
                let remaining = &self.read_buf[self.read_pos..];
                let to_copy = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..to_copy]);
                self.read_pos += to_copy;
                if self.read_pos >= self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, err)));
                }
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    self.read_buf = data;
                    self.read_pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    self.read_buf = text.into_bytes();
                    self.read_pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(_))) => {
                    // Ignore ping/pong frames
                    continue;
                }
            }
        }
    }
}

impl AsyncWrite for WsByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, err)));
            }
            Poll::Ready(Ok(())) => {}
        }
        let len = buf.len();
        if let Err(err) = Pin::new(&mut self.inner).start_send(Message::Binary(buf.to_vec())) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, err)));
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_close(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }
}
