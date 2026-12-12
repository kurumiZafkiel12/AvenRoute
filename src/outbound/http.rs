use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::dns::DnsResolver;
use crate::outbound::tls::{BoxStream, connect_tcp, wrap_profiled_tls};
use crate::route::Target;

#[expect(clippy::too_many_arguments, reason="Keep the established protocol adapter signature")]
pub async fn connect_http(
    server: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    client_fingerprint: Option<&str>,
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let tcp = connect_tcp(server, port, dns).await?;
    let mut stream: BoxStream = Box::new(tcp);

    if use_tls {
        let server_name = sni.unwrap_or(server);
        // CONNECT below is HTTP/1.1; the Chrome profile must not offer h2.
        stream = wrap_profiled_tls(
            stream, server_name, skip_cert_verify, &[], client_fingerprint, true,
        )
        .await?;
    }

    let authority = target.authority();
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(user) = username {
        let pass = password.unwrap_or_default();
        let token = STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while resp.len() < 4096 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream HTTP proxy closed during CONNECT",
            ));
        }
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let status_line = resp
        .split(|&b| b == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .unwrap_or_default();
    let ok = status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code.starts_with('2'));
    if !ok {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("upstream HTTP CONNECT failed: {}", status_line.trim()),
        ));
    }

    Ok(stream)
}
