use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::dns::DnsResolver;
use crate::outbound::tls::{BoxStream, build_rustls_client_config};
use crate::route::Target;

#[allow(dead_code)]
type Blake2b256 = Blake2b<U32>;

pub struct PooledHy2 {
    conn: quinn::Connection,
    _ctrl_send: SendStream,
    _endpoint: Endpoint,
}

fn hy2_pool() -> &'static Mutex<HashMap<String, Arc<PooledHy2>>> {
    static POOL: OnceLock<Mutex<HashMap<String, Arc<PooledHy2>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Pure-Rust Hysteria2 Salamander obfuscation (8-byte salt + BLAKE2b-256 keystream XOR).
#[allow(dead_code)]
pub fn salamander_obfuscate(password: &[u8], salt: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let mut hasher = Blake2b256::new();
    hasher.update(password);
    hasher.update(salt);
    let key: [u8; 32] = hasher.finalize().into();

    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(salt);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    out
}

#[allow(dead_code)]
pub fn salamander_deobfuscate(password: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 8 {
        return None;
    }
    let salt = &packet[..8];
    let mut hasher = Blake2b256::new();
    hasher.update(password);
    hasher.update(salt);
    let key: [u8; 32] = hasher.finalize().into();

    let mut out = Vec::with_capacity(packet.len() - 8);
    for (i, &b) in packet[8..].iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    Some(out)
}

pub struct QuicBiStream {
    pub send: SendStream,
    pub recv: RecvStream,
    // Keep HTTP/3 control stream alive (dropping it sends FIN -> H3_CLOSED_CRITICAL_STREAM!)
    pub _ctrl_send: Option<SendStream>,
    // Keep endpoint & connection alive for the lifetime of the stream
    pub _conn: quinn::Connection,
    pub _endpoint: Endpoint,
    pub _pooled: Option<Arc<PooledHy2>>,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.send)
            .poll_flush(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.send)
            .poll_shutdown(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }
}

pub async fn dial_quic(
    server: &str,
    port: u16,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    dns: &DnsResolver,
) -> io::Result<(Endpoint, quinn::Connection)> {
    let addrs = dns.resolve(server, port).await?;
    let remote = *addrs.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no resolved address for QUIC server",
        )
    })?;

    let tls_cfg = build_rustls_client_config(skip_cert_verify, alpn);
    let quic_crypto = QuicClientConfig::try_from(tls_cfg).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("QUIC TLS config: {e}"))
    })?;
    let client_cfg = ClientConfig::new(Arc::new(quic_crypto));

    let bind_addr = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let mut endpoint = Endpoint::client(bind_addr.parse().unwrap())?;
    endpoint.set_default_client_config(client_cfg);

    let server_name = sni.unwrap_or(server);
    let conn = endpoint
        .connect(remote, server_name)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("QUIC connect error: {e}"),
            )
        })?
        .await
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("QUIC handshake failed: {e}"),
            )
        })?;

    Ok((endpoint, conn))
}

pub fn pick_hy2_port(port: u16, ports: Option<&str>) -> u16 {
    if port > 0 {
        return port;
    }
    if let Some(raw) = ports {
        for part in raw.split(',') {
            let p = part.trim();
            if let Some((start, end)) = p.split_once('-')
                && let (Ok(s), Ok(e)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>())
                && s > 0
                && e >= s
            {
                let span = u32::from(e - s) + 1;
                return s + (rand::random::<u32>() % span) as u16;
            }
            if let Ok(single) = p.parse::<u16>()
                && single > 0
            {
                return single;
            }
        }
    }
    443
}

pub async fn connect_hysteria2(
    server: &str,
    port: u16,
    ports: Option<&str>,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let actual_port = pick_hy2_port(port, ports);
    let mut pw_hash = Blake2b256::new();
    pw_hash.update(password.as_bytes());
    let pw_fp: [u8; 32] = pw_hash.finalize().into();
    let pool_key = format!(
        "{server}:{actual_port}:{}:{}:{}:{:02x?}",
        sni.unwrap_or(server),
        skip_cert_verify,
        alpn.join(","),
        &pw_fp[..8],
    );

    // Try reusing an existing authenticated QUIC connection from the pool
    let cached = hy2_pool()
        .lock()
        .ok()
        .and_then(|map| map.get(&pool_key).cloned())
        .filter(|entry| entry.conn.close_reason().is_none());

    let pooled = if let Some(entry) = cached {
        entry
    } else {
        let effective_alpn = if alpn.is_empty() {
            vec!["h3".to_owned()]
        } else {
            alpn.to_vec()
        };
        let (endpoint, conn) = dial_quic(
            server,
            actual_port,
            sni,
            skip_cert_verify,
            &effective_alpn,
            dns,
        )
        .await?;

        // 1. Open HTTP/3 control stream (type 0x00) + empty SETTINGS frame (0x04, 0x00)
        // MUST stay open for the entire connection lifetime (RFC 9114 Section 6.2.1)
        let mut ctrl_send = conn.open_uni().await.map_err(|e| {
            io::Error::new(io::ErrorKind::Other, format!("Hysteria2 ctrl stream: {e}"))
        })?;
        ctrl_send.write_all(&[0x00, 0x04, 0x00]).await?;

        // 2. Send Hysteria2 HTTP/3 POST /auth request with QPACK literal headers
        let (mut auth_send, mut auth_recv) = conn.open_bi().await.map_err(|e| {
            io::Error::new(io::ErrorKind::Other, format!("Hysteria2 auth stream: {e}"))
        })?;

        let headers_frame = build_h3_auth_frame(password);
        auth_send.write_all(&headers_frame).await?;
        auth_send.finish().map_err(|e| {
            io::Error::new(io::ErrorKind::Other, format!("Hysteria2 auth finish: {e}"))
        })?;

        read_auth_status(&mut auth_recv).await?;

        let entry = Arc::new(PooledHy2 {
            conn,
            _ctrl_send: ctrl_send,
            _endpoint: endpoint,
        });
        if let Ok(mut map) = hy2_pool().lock() {
            map.insert(pool_key.clone(), Arc::clone(&entry));
        }
        entry
    };

    // 3. Open TCP request bidirectional stream on pooled QUIC connection
    let (mut send, mut recv) = match pooled.conn.open_bi().await {
        Ok(pair) => pair,
        Err(e) => {
            if let Ok(mut map) = hy2_pool().lock() {
                map.remove(&pool_key);
            }
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("Hysteria2 TCP stream: {e}"),
            ));
        }
    };

    let authority = target.authority();
    let mut req = Vec::with_capacity(32 + authority.len());
    encode_quic_varint(0x401, &mut req);
    encode_quic_varint(authority.len() as u64, &mut req);
    req.extend_from_slice(authority.as_bytes());
    encode_quic_varint(0, &mut req); // 0-byte padding
    send.write_all(&req).await?;

    // 4. Read TCP response header: status(1) + msg_len(varint) + msg + pad_len(varint) + pad
    let status = recv.read_u8().await?;
    let msg_len = read_quic_varint(&mut recv).await? as usize;
    let mut msg = vec![0u8; msg_len.min(1024)];
    if msg_len > 0 {
        recv.read_exact(&mut msg)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
    }
    let pad_len = read_quic_varint(&mut recv).await? as usize;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len.min(4096)];
        recv.read_exact(&mut pad)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
    }
    if status != 0 {
        let reason = String::from_utf8_lossy(&msg);
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Hysteria2 TCP request failed (status {status}): {reason}"),
        ));
    }

    Ok(Box::new(QuicBiStream {
        send,
        recv,
        _ctrl_send: None,
        _conn: pooled.conn.clone(),
        _endpoint: pooled._endpoint.clone(),
        _pooled: Some(pooled),
    }))
}

async fn read_auth_status(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    const MAX_RESPONSE: u64 = 4096;
    let mut reader = reader.take(MAX_RESPONSE);
    loop {
        let kind = read_quic_varint(&mut reader).await?;
        let len = read_quic_varint(&mut reader).await?;
        if len > reader.limit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Hysteria2 authentication headers exceed size limit",
            ));
        }
        let mut payload = vec![0; len as usize];
        reader.read_exact(&mut payload).await?;
        if kind == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/3 DATA before authentication headers",
            ));
        }
        if kind != 1 {
            continue;
        }
        let headers = qpack::decode_stateless(&mut payload.as_slice(), 8192).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Hysteria2 authentication headers",
            )
        })?;
        let mut statuses = headers
            .fields
            .iter()
            .filter(|h| h.name.as_ref() == b":status");
        let status = statuses
            .next()
            .map(|h| h.value.as_ref())
            .unwrap_or_default();
        if statuses.next().is_some() || status.len() != 3 || !status.iter().all(u8::is_ascii_digit)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Hysteria2 authentication status",
            ));
        }
        match status[0] {
            b'1' => continue,
            _ if status == b"233" => return Ok(()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Hysteria2 authentication rejected (expected HTTP/3 status 233)",
                ));
            }
        }
    }
}

fn build_h3_auth_frame(password: &str) -> Vec<u8> {
    // QPACK encoded field section (Required Insert Count=0, Delta Base=0)
    let mut qpack = vec![0x00, 0x00];
    // Static indexed :method = POST (index 20 -> 0xC0 | 20 = 0xD4)
    qpack.push(0xC0 | 20);
    // Static indexed :scheme = https (index 23 -> 0xC0 | 23 = 0xD7)
    qpack.push(0xC0 | 23);
    // Literal :authority = hysteria (static name index 0 -> 0x50 | 0)
    encode_qpack_literal_with_name_ref(&mut qpack, 0, b"hysteria");
    // Literal :path = /auth (static name index 1 -> 0x50 | 1)
    encode_qpack_literal_with_name_ref(&mut qpack, 1, b"/auth");
    // Literal headers without name reference
    encode_qpack_literal(&mut qpack, b"hysteria-auth", password.as_bytes());
    encode_qpack_literal(&mut qpack, b"hysteria-cc-rx", b"0");
    encode_qpack_literal(&mut qpack, b"hysteria-padding", b"avenroute002");

    // HTTP/3 HEADERS frame: type=0x01 + varint(len) + qpack
    let mut frame = Vec::with_capacity(8 + qpack.len());
    encode_quic_varint(0x01, &mut frame);
    encode_quic_varint(qpack.len() as u64, &mut frame);
    frame.extend_from_slice(&qpack);
    frame
}

fn encode_qpack_literal_with_name_ref(out: &mut Vec<u8>, static_idx: u8, value: &[u8]) {
    // 01 N=0 T=1 (static) + 4-bit prefix index
    out.push(0x50 | (static_idx & 0x0F));
    encode_qpack_str(out, value);
}

fn encode_qpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    // 001 N=0 H=0 + 3-bit prefix name length
    encode_qpack_prefixed_int(out, 0x20, 3, name.len());
    out.extend_from_slice(name);
    encode_qpack_str(out, value);
}

fn encode_qpack_str(out: &mut Vec<u8>, val: &[u8]) {
    // H=0 (plain ASCII) + 7-bit prefix length
    encode_qpack_prefixed_int(out, 0x00, 7, val.len());
    out.extend_from_slice(val);
}

fn encode_qpack_prefixed_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
    } else {
        out.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val as u8) & 0x7F) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

pub fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let b = (val as u16 | 0x4000).to_be_bytes();
        out.extend_from_slice(&b);
    } else if val < 1_073_741_824 {
        let b = (val as u32 | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    } else {
        let b = (val | 0xC000_0000_0000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    }
}

async fn read_quic_varint(recv: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = recv.read_u8().await?;
    let tag = first >> 6;
    let mut val = u64::from(first & 0x3F);
    let extra = match tag {
        0 => 0,
        1 => 1,
        2 => 3,
        _ => 7,
    };
    for _ in 0..extra {
        val = (val << 8) | u64::from(recv.read_u8().await?);
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn auth_completes_when_final_headers_arrive_without_fin() {
        use tokio::io::AsyncWriteExt;
        let (mut sender, mut receiver) = tokio::io::duplex(128);
        sender
            .write_all(&[1, 8, 0, 0, 0x5f, 9, 3, b'2', b'3', b'3'])
            .await
            .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(150),
            read_auth_status(&mut receiver),
        )
        .await;
        assert!(
            matches!(result, Ok(Ok(()))),
            "authentication waited for stream closure: {result:?}"
        );
        drop(sender);
    }

    #[tokio::test]
    async fn h3_auth_accepts_huffman_encoded_status_233() {
        // QPACK literal value with static name reference 24 (:status).
        let bits = u32::from_str_radix("000100110010110011111111", 2).unwrap();
        let status = bits.to_be_bytes();
        let response = [1, 8, 0, 0, 0x5f, 9, 0x83, status[1], status[2], status[3]];
        assert!(read_auth_status(&mut response.as_slice()).await.is_ok());
    }

    #[tokio::test]
    async fn auth_rejects_non_233_final_status() {
        let response = [1, 8, 0, 0, 0x5f, 9, 3, b'4', b'0', b'3'];
        let err = read_auth_status(&mut response.as_slice())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn quic_varint_and_h3_auth_frame() {
        let mut buf = Vec::new();
        encode_quic_varint(0x401, &mut buf);
        assert_eq!(buf, vec![0x44, 0x01]);

        let frame = build_h3_auth_frame("my-hy2-pass");
        assert_eq!(frame[0], 0x01); // H3 HEADERS frame type
        assert!(frame.windows(11).any(|w| w == b"my-hy2-pass"));

        let obfs = salamander_obfuscate(b"salamander-key", &[1, 2, 3, 4, 5, 6, 7, 8], b"quic-pkt");
        let plain = salamander_deobfuscate(b"salamander-key", &obfs).unwrap();
        assert_eq!(plain, b"quic-pkt");
    }
}
