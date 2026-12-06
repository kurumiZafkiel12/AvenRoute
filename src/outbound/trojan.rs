use std::io;

use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use crate::config::WsOpts;
use crate::dns::DnsResolver;
use crate::outbound::socks5::encode_socks_addr;
use crate::outbound::tls::{BoxStream, connect_tcp, wrap_tls, wrap_ws};
use crate::route::Target;

pub async fn connect_trojan(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    network: Option<&str>,
    ws_opts: Option<&WsOpts>,
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let tcp = connect_tcp(server, port, dns).await?;
    let server_name = sni.unwrap_or(server);
    let mut stream: BoxStream = wrap_tls(Box::new(tcp), server_name, skip_cert_verify, alpn).await?;

    if network.is_some_and(|n| n.eq_ignore_ascii_case("ws")) {
        let path = ws_opts
            .and_then(|o| o.path.as_deref())
            .unwrap_or("/");
        let empty = std::collections::HashMap::new();
        let headers = ws_opts.map(|o| &o.headers).unwrap_or(&empty);
        let ws_host = headers
            .get("Host")
            .or_else(|| headers.get("host"))
            .map(String::as_str)
            .unwrap_or(server_name);
        stream = wrap_ws(stream, ws_host, path, headers).await?;
    }

    let hash_hex = sha224_hex(password);
    let mut req = Vec::with_capacity(64 + 32);
    req.extend_from_slice(hash_hex.as_bytes());
    req.extend_from_slice(b"\r\n");
    req.push(0x01); // CMD = CONNECT
    encode_socks_addr(&mut req, target)?;
    req.extend_from_slice(b"\r\n");
    stream.write_all(&req).await?;
    stream.flush().await?;

    Ok(stream)
}

fn sha224_hex(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = String::with_capacity(56);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojan_sha224_hex_length() {
        let hex = sha224_hex("password");
        assert_eq!(hex.len(), 56);
        assert_eq!(
            hex,
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
    }
}
