use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInPlace;
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::config::{GrpcOpts, WsOpts};
use crate::dns::DnsResolver;
use crate::outbound::grpc::wrap_grpc;
use crate::outbound::tls::{BoxStream, connect_tcp, wrap_tls, wrap_ws};
use crate::route::Target;

const VMESS_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_SALT_CONST: &[u8] = b"VMess AEAD KDF";
const MAX_CHUNK_SIZE: usize = 16384;
const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl VmessSecurity {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Self::ChaCha20Poly1305,
            "none" | "zero" => Self::None,
            _ => Self::Aes128Gcm,
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Aes128Gcm => 3,
            Self::ChaCha20Poly1305 => 4,
            Self::None => 5,
        }
    }
}

/// Recursive HMAC-SHA256 KDF defined by V2Ray VMess AEAD specification.
fn vmess_kdf(key: &[u8], paths: &[&[u8]]) -> [u8; 32] {
    // Base function: HMAC-SHA256(key = KDF_SALT_CONST, msg = ...)
    // Each path wraps the previous HMAC as the inner hash function.
    // Equivalent iterative construction using nested HMACs:
    fn apply_hmac(outer_key: &[u8], data: &[u8], depth_keys: &[&[u8]]) -> [u8; 32] {
        if depth_keys.is_empty() {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(outer_key).unwrap();
            mac.update(data);
            return mac.finalize().into_bytes().into();
        }
        // Standard HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m)) where H is recursive
        let k_prime: [u8; 64] = if outer_key.len() > 64 {
            let hashed = apply_hmac(depth_keys[0], outer_key, &depth_keys[1..]);
            let mut block = [0u8; 64];
            block[..32].copy_from_slice(&hashed);
            block
        } else {
            let mut block = [0u8; 64];
            block[..outer_key.len()].copy_from_slice(outer_key);
            block
        };
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5Cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k_prime[i];
            opad[i] ^= k_prime[i];
        }
        let mut inner_msg = Vec::with_capacity(64 + data.len());
        inner_msg.extend_from_slice(&ipad);
        inner_msg.extend_from_slice(data);
        let inner_hash = apply_hmac(depth_keys[0], &inner_msg, &depth_keys[1..]);

        let mut outer_msg = Vec::with_capacity(64 + 32);
        outer_msg.extend_from_slice(&opad);
        outer_msg.extend_from_slice(&inner_hash);
        apply_hmac(depth_keys[0], &outer_msg, &depth_keys[1..])
    }

    let mut stack: Vec<&[u8]> = Vec::with_capacity(paths.len() + 1);
    for &p in paths.iter().rev() {
        stack.push(p);
    }
    stack.push(KDF_SALT_CONST);
    apply_hmac(stack[0], key, &stack[1..])
}

fn kdf16(key: &[u8], paths: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, paths);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn kdf12(key: &[u8], paths: &[&[u8]]) -> [u8; 12] {
    let full = vmess_kdf(key, paths);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

fn cmd_key(uuid: &Uuid) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(uuid.as_bytes());
    hasher.update(VMESS_MAGIC);
    hasher.finalize().into()
}

fn create_auth_id(cmd_key: &[u8; 16], timestamp: u64, rand_bytes: [u8; 4]) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&timestamp.to_be_bytes());
    buf[8..12].copy_from_slice(&rand_bytes);
    let crc = crc32fast::hash(&buf[..12]);
    buf[12..16].copy_from_slice(&crc.to_be_bytes());

    let aes_key = kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    let cipher = Aes128::new_from_slice(&aes_key).unwrap();
    let mut block = aes::Block::from(buf);
    cipher.encrypt_block(&mut block);
    block.into()
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn chacha_key_from_16(key16: &[u8; 16]) -> [u8; 32] {
    let k1: [u8; 16] = Md5::digest(key16).into();
    let k2: [u8; 16] = Md5::digest(k1).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&k1);
    out[16..].copy_from_slice(&k2);
    out
}

enum BodyCipher {
    Aes128(Aes128Gcm),
    ChaCha20(ChaCha20Poly1305),
    None,
}

impl BodyCipher {
    fn new(sec: VmessSecurity, key16: &[u8; 16]) -> Self {
        match sec {
            VmessSecurity::Aes128Gcm => Self::Aes128(Aes128Gcm::new_from_slice(key16).unwrap()),
            VmessSecurity::ChaCha20Poly1305 => {
                let k32 = chacha_key_from_16(key16);
                Self::ChaCha20(ChaCha20Poly1305::new_from_slice(&k32).unwrap())
            }
            VmessSecurity::None => Self::None,
        }
    }

    fn encrypt(&self, count: u16, iv: &[u8; 16], buf: &mut Vec<u8>) -> io::Result<()> {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv[2..12]);
        match self {
            Self::Aes128(c) => c
                .encrypt_in_place((&nonce).into(), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess AES encrypt failed")),
            Self::ChaCha20(c) => c
                .encrypt_in_place((&nonce).into(), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess ChaCha encrypt failed")),
            Self::None => Ok(()),
        }
    }

    fn decrypt(&self, count: u16, iv: &[u8; 16], buf: &mut Vec<u8>) -> io::Result<()> {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv[2..12]);
        match self {
            Self::Aes128(c) => c
                .decrypt_in_place((&nonce).into(), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess AES decrypt failed")),
            Self::ChaCha20(c) => c
                .decrypt_in_place((&nonce).into(), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess ChaCha decrypt failed")),
            Self::None => Ok(()),
        }
    }
}

enum RespReadState {
    HeaderLen { buf: [u8; 2 + TAG_LEN], pos: usize },
    HeaderBody { buf: Vec<u8>, pos: usize },
    ChunkLen { buf: [u8; 2], pos: usize },
    ChunkBody { buf: Vec<u8>, pos: usize },
    Yielding { buf: Vec<u8>, pos: usize },
}

struct VmessStream {
    inner: BoxStream,
    security: VmessSecurity,
    req_cipher: BodyCipher,
    req_iv: [u8; 16],
    req_count: u16,
    resp_cipher: BodyCipher,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_v: u8,
    resp_count: u16,
    read_state: RespReadState,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl VmessStream {
    fn poll_flush_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.read_state {
                RespReadState::Yielding { buf, pos } => {
                    let rem = &buf[*pos..];
                    let n = rem.len().min(out.remaining());
                    out.put_slice(&rem[..n]);
                    *pos += n;
                    if *pos >= buf.len() {
                        this.read_state = RespReadState::ChunkLen {
                            buf: [0u8; 2],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                RespReadState::HeaderLen { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let len_key = kdf16(&this.resp_key, &[b"AEAD Resp Header Len Key"]);
                    let len_iv = kdf12(&this.resp_iv, &[b"AEAD Resp Header Len IV"]);
                    let aead = Aes128Gcm::new_from_slice(&len_key).unwrap();
                    let mut dec = buf.to_vec();
                    aead.decrypt_in_place((&len_iv).into(), b"", &mut dec)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VMess AEAD response header len decrypt failed",
                            )
                        })?;
                    let resp_len = u16::from_be_bytes([dec[0], dec[1]]) as usize;
                    this.read_state = RespReadState::HeaderBody {
                        buf: vec![0u8; resp_len + TAG_LEN],
                        pos: 0,
                    };
                }
                RespReadState::HeaderBody { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated VMess response header",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let hdr_key = kdf16(&this.resp_key, &[b"AEAD Resp Header Key"]);
                    let hdr_iv = kdf12(&this.resp_iv, &[b"AEAD Resp Header IV"]);
                    let aead = Aes128Gcm::new_from_slice(&hdr_key).unwrap();
                    let mut dec = std::mem::take(buf);
                    aead.decrypt_in_place((&hdr_iv).into(), b"", &mut dec)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VMess AEAD response header decrypt failed",
                            )
                        })?;
                    if dec.is_empty() || dec[0] != this.resp_v {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess response auth byte mismatch",
                        )));
                    }
                    this.read_state = RespReadState::ChunkLen {
                        buf: [0u8; 2],
                        pos: 0,
                    };
                }
                RespReadState::ChunkLen { buf, pos } => {
                    while *pos < 2 {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let chunk_len = u16::from_be_bytes(*buf) as usize;
                    if chunk_len == 0
                        || (this.security != VmessSecurity::None && chunk_len == TAG_LEN)
                    {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_state = RespReadState::ChunkBody {
                        buf: vec![0u8; chunk_len],
                        pos: 0,
                    };
                }
                RespReadState::ChunkBody { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated VMess chunk body",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let mut payload = std::mem::take(buf);
                    this.resp_cipher
                        .decrypt(this.resp_count, &this.resp_iv, &mut payload)?;
                    this.resp_count = this.resp_count.wrapping_add(1);
                    this.read_state = RespReadState::Yielding {
                        buf: payload,
                        pos: 0,
                    };
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_flush_write(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_CHUNK_SIZE);
        let mut chunk = buf[..n].to_vec();
        this.req_cipher
            .encrypt(this.req_count, &this.req_iv, &mut chunk)?;
        this.req_count = this.req_count.wrapping_add(1);

        let mut framed = Vec::with_capacity(2 + chunk.len());
        framed.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        framed.extend_from_slice(&chunk);
        this.write_buf = framed;
        this.write_pos = 0;
        let _ = this.poll_flush_write(cx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub async fn connect_vmess(
    server: &str,
    port: u16,
    uuid_str: &str,
    cipher_name: Option<&str>,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    network: Option<&str>,
    ws_opts: Option<&WsOpts>,
    grpc_opts: Option<&GrpcOpts>,
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let uuid = Uuid::parse_str(uuid_str.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid VMess UUID: {e}")))?;
    let security = VmessSecurity::parse(cipher_name);

    let tcp = connect_tcp(server, port, dns).await?;
    let mut stream: BoxStream = Box::new(tcp);

    let server_name = sni.unwrap_or(server);
    let is_grpc = network.is_some_and(|n| n.eq_ignore_ascii_case("grpc"));
    let effective_alpn: Vec<String> = if alpn.is_empty() && is_grpc {
        vec!["h2".to_owned()]
    } else {
        alpn.to_vec()
    };

    if use_tls {
        stream = wrap_tls(stream, server_name, skip_cert_verify, &effective_alpn).await?;
    }

    if network.is_some_and(|n| n.eq_ignore_ascii_case("ws")) {
        let path = ws_opts.and_then(|o| o.path.as_deref()).unwrap_or("/");
        let empty = std::collections::HashMap::new();
        let headers = ws_opts.map(|o| &o.headers).unwrap_or(&empty);
        let ws_host = headers
            .get("Host")
            .or_else(|| headers.get("host"))
            .map(String::as_str)
            .unwrap_or(server_name);
        stream = wrap_ws(stream, ws_host, path, headers).await?;
    } else if is_grpc {
        let svc = grpc_opts
            .and_then(|g| g.grpc_service_name.as_deref())
            .unwrap_or("GunService");
        stream = wrap_grpc(stream, server_name, svc).await?;
    }

    // Build VMess AEAD request header
    let ckey = cmd_key(&uuid);
    let mut body_iv = [0u8; 16];
    let mut body_key = [0u8; 16];
    let mut rand4 = [0u8; 4];
    let mut nonce = [0u8; 8];
    let mut resp_v_arr = [0u8; 1];
    {
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut body_iv);
        rng.fill_bytes(&mut body_key);
        rng.fill_bytes(&mut rand4);
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut resp_v_arr);
    }
    let resp_v = resp_v_arr[0];

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let auth_id = create_auth_id(&ckey, timestamp, rand4);

    let mut header = Vec::with_capacity(96);
    header.push(1); // Version 1
    header.extend_from_slice(&body_iv);
    header.extend_from_slice(&body_key);
    header.push(resp_v);
    header.push(0x01); // Opt: Standard format data stream
    header.push(security.code()); // P=0, Sec=security
    header.push(0x00); // Reserved
    header.push(0x01); // Command = TCP
    header.extend_from_slice(&target.port().to_be_bytes());
    match target.ip() {
        Some(IpAddr::V4(v4)) => {
            header.push(0x01);
            header.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            header.push(0x03);
            header.extend_from_slice(&v6.octets());
        }
        None => {
            let domain_str = target.host_str();
            let d = domain_str.as_bytes();
            header.push(0x02);
            header.push(d.len() as u8);
            header.extend_from_slice(d);
        }
    }
    let checksum = fnv1a_32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    // Seal AEAD header length + header body
    let len_key = kdf16(&ckey, &[b"VMess Header AEAD Key_Length", &auth_id, &nonce]);
    let len_iv = kdf12(&ckey, &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce]);
    let mut enc_len = (header.len() as u16).to_be_bytes().to_vec();
    Aes128Gcm::new_from_slice(&len_key)
        .unwrap()
        .encrypt_in_place((&len_iv).into(), &auth_id, &mut enc_len)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess header len seal failed"))?;

    let hdr_key = kdf16(&ckey, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
    let hdr_iv = kdf12(&ckey, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]);
    let mut enc_hdr = header;
    Aes128Gcm::new_from_slice(&hdr_key)
        .unwrap()
        .encrypt_in_place((&hdr_iv).into(), &auth_id, &mut enc_hdr)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess header seal failed"))?;

    let mut packet = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
    packet.extend_from_slice(&auth_id);
    packet.extend_from_slice(&enc_len);
    packet.extend_from_slice(&nonce);
    packet.extend_from_slice(&enc_hdr);
    stream.write_all(&packet).await?;
    stream.flush().await?;

    let resp_key_full: [u8; 32] = Sha256::digest(body_key).into();
    let resp_iv_full: [u8; 32] = Sha256::digest(body_iv).into();
    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&resp_key_full[..16]);
    resp_iv.copy_from_slice(&resp_iv_full[..16]);

    Ok(Box::new(VmessStream {
        inner: stream,
        security,
        req_cipher: BodyCipher::new(security, &body_key),
        req_iv: body_iv,
        req_count: 0,
        resp_cipher: BodyCipher::new(security, &resp_key),
        resp_key,
        resp_iv,
        resp_v,
        resp_count: 0,
        read_state: RespReadState::HeaderLen {
            buf: [0u8; 2 + TAG_LEN],
            pos: 0,
        },
        write_buf: Vec::new(),
        write_pos: 0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmess_kdf_and_body_cipher_roundtrip() {
        let uuid = Uuid::parse_str("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let ck = cmd_key(&uuid);
        let auth = create_auth_id(&ck, 1_700_000_000, [1, 2, 3, 4]);
        assert_eq!(auth.len(), 16);

        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        for sec in [
            VmessSecurity::Aes128Gcm,
            VmessSecurity::ChaCha20Poly1305,
            VmessSecurity::None,
        ] {
            let enc = BodyCipher::new(sec, &key);
            let dec = BodyCipher::new(sec, &key);
            let mut data = b"hello vmess aead!".to_vec();
            enc.encrypt(0, &iv, &mut data).unwrap();
            dec.decrypt(0, &iv, &mut data).unwrap();
            assert_eq!(data, b"hello vmess aead!");
        }
    }
}
