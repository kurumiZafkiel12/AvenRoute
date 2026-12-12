use std::io;

use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use crate::outbound::socks5::encode_socks_addr;
use crate::outbound::tls::{BoxStream, wrap_profiled_tls};
use crate::route::Target;

use super::transport::Transport;

#[expect(clippy::too_many_arguments, reason="Keep the established protocol adapter signature")]
pub(super) async fn connect_trojan_over(
    base: BoxStream,
    server: &str,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    client_fingerprint: Option<&str>,
    alpn: &[String],
    transport: Transport<'_>,
    target: &Target,
) -> io::Result<BoxStream> {
    let server_name = sni.unwrap_or(server);
    let effective_alpn = transport.alpn(alpn)?;
    let mut stream = wrap_profiled_tls(
        base,
        server_name,
        skip_cert_verify,
        &effective_alpn,
        client_fingerprint,
        matches!(transport, Transport::WebSocket(_)),
    )
    .await?;

    stream = transport.wrap(stream, server_name).await?;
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
