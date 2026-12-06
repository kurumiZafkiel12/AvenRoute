use std::io;
use std::net::IpAddr;

use uuid::Uuid;

use crate::dns::DnsResolver;
use crate::outbound::hysteria2::{QuicBiStream, dial_quic};
use crate::outbound::tls::BoxStream;
use crate::route::Target;

const TUIC_VERSION_V5: u8 = 0x05;
const TUIC_CMD_AUTHENTICATE: u8 = 0x00;
const TUIC_CMD_CONNECT: u8 = 0x01;

pub async fn connect_tuic(
    server: &str,
    port: u16,
    uuid_str: &str,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let uuid = Uuid::parse_str(uuid_str.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TUIC UUID: {e}")))?;

    let effective_alpn = if alpn.is_empty() {
        vec!["h3".to_owned()]
    } else {
        alpn.to_vec()
    };
    let (endpoint, conn) = dial_quic(
        server,
        port,
        sni,
        skip_cert_verify,
        &effective_alpn,
        dns,
    )
    .await?;

    // 1. TUIC v5 Authenticate unidirectional stream
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::Other,
                "TUIC v5 TLS keying material export failed",
            )
        })?;

    let mut auth_stream = conn
        .open_uni()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC auth stream: {e}")))?;
    let mut auth_pkt = Vec::with_capacity(2 + 16 + 32);
    auth_pkt.push(TUIC_VERSION_V5);
    auth_pkt.push(TUIC_CMD_AUTHENTICATE);
    auth_pkt.extend_from_slice(uuid.as_bytes());
    auth_pkt.extend_from_slice(&token);
    auth_stream.write_all(&auth_pkt).await?;
    auth_stream
        .finish()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC auth finish: {e}")))?;

    // 2. TUIC v5 Connect bidirectional stream
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC connect stream: {e}")))?;
    let mut req = Vec::with_capacity(64);
    req.push(TUIC_VERSION_V5);
    req.push(TUIC_CMD_CONNECT);
    encode_tuic_addr(&mut req, target)?;
    send.write_all(&req).await?;

    Ok(Box::new(QuicBiStream {
        send,
        recv,
        _ctrl_send: None,
        _conn: conn,
        _endpoint: endpoint,
        _pooled: None,
    }))
}

pub fn encode_tuic_addr(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match target.ip() {
        Some(IpAddr::V4(v4)) => {
            out.push(0x01); // IPv4
            out.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            out.push(0x02); // IPv6
            out.extend_from_slice(&v6.octets());
        }
        None => {
            let domain = target.host_str();
            let bytes = domain.as_bytes();
            if bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUIC domain exceeds 255 bytes",
                ));
            }
            out.push(0x00); // Domain
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_addr_encoding() {
        let t = Target::new("example.com", 443).unwrap();
        let mut buf = Vec::new();
        encode_tuic_addr(&mut buf, &t).unwrap();
        assert_eq!(buf[0], 0x00);
        assert_eq!(buf[1], 11);
        assert_eq!(&buf[2..13], b"example.com");
        assert_eq!(&buf[13..15], &443u16.to_be_bytes());
    }
}
