use std::borrow::Cow;
use std::io;
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use http::uri::{Authority, PathAndQuery};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use crate::config::{GrpcOpts, ProxyConfig, WsOpts, XHttpOpts};

use super::grpc::wrap_grpc;
use super::tls::{BoxStream, wrap_ws};
use super::xhttp::wrap_xhttp;

const HEADER_LIMIT: usize = 16 * 1024;
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
pub(super) enum Transport<'a> {
    Tcp,
    WebSocket(Option<&'a WsOpts>),
    Grpc(Option<&'a GrpcOpts>),
    HttpUpgrade(Option<&'a WsOpts>),
    XHttp {
        options: Option<&'a XHttpOpts>,
        tls: bool,
    },
}

impl<'a> Transport<'a> {
    pub(super) fn from_proxy(cfg: &'a ProxyConfig) -> io::Result<Self> {
        let network = cfg.network.as_deref().unwrap_or("tcp").trim();
        let opts = cfg.ws_opts.as_ref();
        match network.to_ascii_lowercase().as_str() {
            "" | "tcp" | "raw" => Ok(Self::Tcp),
            "ws" if opts.is_some_and(|opts| opts.http_upgrade) => Ok(Self::HttpUpgrade(opts)),
            "ws" => Ok(Self::WebSocket(opts)),
            "grpc" => Ok(Self::Grpc(cfg.grpc_opts.as_ref())),
            "httpupgrade" => Ok(Self::HttpUpgrade(opts)),
            "xhttp" | "splithttp" => Ok(Self::XHttp {
                options: cfg.xhttp_opts.as_ref(),
                tls: cfg.proxy_type.trim().eq_ignore_ascii_case("trojan")
                    || cfg.tls.unwrap_or(false)
                    || cfg
                        .reality_opts
                        .as_ref()
                        .and_then(|opts| opts.public_key.as_ref())
                        .is_some(),
            }),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported outbound transport `{network}`"),
            )),
        }
    }

    pub(super) fn alpn(self, configured: &'a [String]) -> io::Result<Cow<'a, [String]>> {
        match self {
            Self::HttpUpgrade(_) => {
                if !configured.is_empty() && !configured.iter().any(|proto| proto == "http/1.1") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "HTTPUpgrade requires HTTP/1.1 ALPN",
                    ));
                }
                Ok(Cow::Owned(vec!["http/1.1".to_owned()]))
            }
            Self::XHttp { .. } => {
                if !configured.is_empty() && !configured.iter().any(|proto| proto == "h2") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "XHTTP currently requires HTTP/2 ALPN",
                    ));
                }
                Ok(Cow::Owned(vec!["h2".to_owned()]))
            }
            Self::Grpc(_) if configured.is_empty() => Ok(Cow::Owned(vec!["h2".to_owned()])),
            _ => Ok(Cow::Borrowed(configured)),
        }
    }

    pub(super) async fn wrap(self, stream: BoxStream, server_name: &str) -> io::Result<BoxStream> {
        match self {
            Self::Tcp => Ok(stream),
            Self::XHttp { options, tls } => wrap_xhttp(stream, server_name, options, tls).await,
            Self::Grpc(opts) => {
                let service = opts
                    .and_then(|opts| opts.grpc_service_name.as_deref())
                    .unwrap_or("GunService");
                wrap_grpc(stream, server_name, service).await
            }
            Self::WebSocket(opts) | Self::HttpUpgrade(opts) => {
                let host = opts
                    .and_then(|opts| {
                        opts.host.as_deref().or_else(|| {
                            opts.headers
                                .get("Host")
                                .or_else(|| opts.headers.get("host"))
                                .or_else(|| {
                                    opts.headers.iter().find_map(|(name, value)| {
                                        name.eq_ignore_ascii_case("host").then_some(value)
                                    })
                                })
                                .map(String::as_str)
                        })
                    })
                    .unwrap_or(server_name);
                let path = opts.and_then(|opts| opts.path.as_deref()).unwrap_or("/");
                let empty = std::collections::HashMap::new();
                let headers = opts.map_or(&empty, |opts| &opts.headers);
                if matches!(self, Self::WebSocket(_)) {
                    wrap_ws(stream, host, path, headers).await
                } else {
                    timeout(UPGRADE_TIMEOUT, upgrade(stream, host, path, headers)).await?
                }
            }
        }
    }
}

async fn upgrade(
    mut stream: BoxStream,
    host: &str,
    path: &str,
    headers: &std::collections::HashMap<String, String>,
) -> io::Result<BoxStream> {
    let host = match host.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => format!("[{ip}]"),
        Err(_) => host.to_owned(),
    };
    let authority = host
        .parse::<Authority>()
        .ok()
        .filter(|authority| !authority.as_str().contains('@'))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTPUpgrade host"))?;
    let path = if path.starts_with('/') {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(format!("/{path}"))
    };
    let path = path
        .parse::<PathAndQuery>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTPUpgrade path"))?;
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    for (name, value) in headers {
        let name = name.parse::<HeaderName>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTPUpgrade header name",
            )
        })?;
        if matches!(
            name.as_str(),
            "host" | "connection" | "upgrade" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        HeaderValue::from_str(value).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTPUpgrade header value",
            )
        })?;
        request.push_str(name.as_str());
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
        if request.len() + 2 > HEADER_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTPUpgrade headers too large",
            ));
        }
    }
    if request.len() + 2 > HEADER_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTPUpgrade request too large",
        ));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    // The upgraded transport is a byte stream. A read may contain both the 101
    // headers and the start of proxy data, which must stay in the reader.
    let mut reader = BufReader::new(stream);
    let mut response = Vec::new();
    while response.len() < HEADER_LIMIT {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTPUpgrade response",
            ));
        }
        let old_len = response.len();
        let n = (HEADER_LIMIT - old_len).min(bytes.len());
        response.extend_from_slice(&bytes[..n]);
        let start = old_len.saturating_sub(3);
        if let Some(index) = response[start..]
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
        {
            let end = start + index + 4;
            validate_response(&response[..end])?;
            reader.consume(end - old_len);
            return Ok(Box::new(reader));
        }
        reader.consume(n);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "HTTPUpgrade response headers too large",
    ))
}

fn validate_response(data: &[u8]) -> io::Result<()> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    let status = response.parse(data).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "malformed HTTPUpgrade response")
    })?;
    if !status.is_complete() || response.version != Some(1) || response.code != Some(101) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "HTTPUpgrade expected HTTP/1.1 status 101",
        ));
    }
    let has_token = |name: &str, token: &str| {
        response.headers.iter().any(|header| {
            header.name.eq_ignore_ascii_case(name)
                && std::str::from_utf8(header.value).is_ok_and(|value| {
                    value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case(token))
                })
        })
    };
    if !has_token("connection", "upgrade") || !has_token("upgrade", "websocket") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTPUpgrade response headers",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn http_upgrade_preserves_coalesced_data_and_relays_raw_bytes() {
        let (client, mut server) = tokio::io::duplex(1024);
        let peer = tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(server.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("GET /tunnel?q=1 HTTP/1.1\r\nHost: gateway.example\r\n"));
            assert!(request.contains("\r\nx-route: value\r\n"));
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nconnection: keep-alive, Upgr")
                .await
                .unwrap();
            tokio::task::yield_now().await;
            server
                .write_all(b"ade\r\nUpgrade: WebSocket\r\n\r\nhello")
                .await
                .unwrap();
            let mut reply = [0; 5];
            server.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"world");
        });
        let opts = WsOpts {
            host: Some("gateway.example".to_owned()),
            path: Some("/tunnel?q=1".to_owned()),
            headers: [("X-Route".to_owned(), "value".to_owned())].into(),
            ..WsOpts::default()
        };
        let mut stream = Transport::HttpUpgrade(Some(&opts))
            .wrap(Box::new(client), "unused.example")
            .await
            .unwrap();
        let mut greeting = [0; 5];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"hello");
        stream.write_all(b"world").await.unwrap();
        peer.await.unwrap();
    }

    #[test]
    fn http_upgrade_rejects_wrong_status_or_protocol() {
        for response in [
            b"HTTP/1.1 200 OK\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".as_slice(),
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\nUpgrade: websocket\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
        ] {
            assert!(validate_response(response).is_err());
        }
        assert!(
            Transport::HttpUpgrade(None)
                .alpn(&["h2".to_owned()])
                .is_err()
        );
    }
}
