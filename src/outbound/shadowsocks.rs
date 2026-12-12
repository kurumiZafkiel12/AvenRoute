use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(feature="full")]
use crate::dns::DnsResolver;
use crate::outbound::socks5::encode_socks_addr;
use crate::outbound::tls::BoxStream;
#[cfg(feature="full")]
use crate::outbound::tls::connect_tcp;
use crate::route::Target;

const TAG_LEN: usize = 16;
const MAX_PAYLOAD_LEN: usize = 0x3FFF; // 16383 bytes per SS AEAD spec
const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";
const SS2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl SsCipher {
    pub fn parse(name: &str) -> io::Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly1305),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Shadowsocks cipher: {other}"),
            )),
        }
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305
        )
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3ChaCha20Poly1305 => 32,
        }
    }

    fn salt_len(self) -> usize {
        self.key_len()
    }
}

#[expect(clippy::large_enum_variant, reason="Keep existing inline protocol state without adding heap allocations")]
enum AeadKey {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha20(ChaCha20Poly1305),
}

impl AeadKey {
    fn new(cipher: SsCipher, subkey: &[u8]) -> Self {
        match cipher {
            SsCipher::Aes128Gcm | SsCipher::Blake3Aes128Gcm => {
                Self::Aes128(Aes128Gcm::new_from_slice(subkey).unwrap())
            }
            SsCipher::Aes256Gcm | SsCipher::Blake3Aes256Gcm => {
                Self::Aes256(Aes256Gcm::new_from_slice(subkey).unwrap())
            }
            SsCipher::ChaCha20Poly1305 | SsCipher::Blake3ChaCha20Poly1305 => {
                Self::ChaCha20(ChaCha20Poly1305::new_from_slice(subkey).unwrap())
            }
        }
    }

    fn encrypt_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> io::Result<()> {
        let res = match self {
            Self::Aes128(c) => c.encrypt_in_place(nonce.into(), b"", buf),
            Self::Aes256(c) => c.encrypt_in_place(nonce.into(), b"", buf),
            Self::ChaCha20(c) => c.encrypt_in_place(nonce.into(), b"", buf),
        };
        res.map_err(|_| io::Error::other("SS AEAD encrypt failed"))
    }

    fn decrypt_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> io::Result<()> {
        let res = match self {
            Self::Aes128(c) => c.decrypt_in_place(nonce.into(), b"", buf),
            Self::Aes256(c) => c.decrypt_in_place(nonce.into(), b"", buf),
            Self::ChaCha20(c) => c.decrypt_in_place(nonce.into(), b"", buf),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AEAD decrypt failed"))
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(p) = prev {
            hasher.update(p);
        }
        hasher.update(password);
        let digest: [u8; 16] = hasher.finalize().into();
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

fn derive_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut okm = vec![0u8; key_len];
    hk.expand(SS_SUBKEY_INFO, &mut okm)
        .expect("HKDF expand with valid length");
    okm
}

fn increment_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
}

enum ReadState {
    ReadingSalt {
        buf: Vec<u8>,
        pos: usize,
    },
    ReadingLen {
        buf: [u8; 2 + TAG_LEN],
        pos: usize,
    },
    ReadingPayload {
        buf: Vec<u8>,
        pos: usize,
    },
    Yielding {
        buf: Vec<u8>,
        pos: usize,
    },
}

pub struct SsAeadStream {
    inner: BoxStream,
    cipher: SsCipher,
    master_key: Vec<u8>,
    // Write state
    enc_key: AeadKey,
    enc_nonce: [u8; 12],
    write_buf: Vec<u8>,
    write_pos: usize,
    // Read state
    dec_key: Option<AeadKey>,
    dec_nonce: [u8; 12],
    read_state: ReadState,
}

impl SsAeadStream {
    pub fn new(inner: BoxStream, cipher: SsCipher, password: &str) -> Self {
        let master_key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
        let mut salt = vec![0u8; cipher.salt_len()];
        rand::thread_rng().fill_bytes(&mut salt);
        let enc_subkey = derive_subkey(&master_key, &salt, cipher.key_len());
        let enc_key = AeadKey::new(cipher, &enc_subkey);

        Self {
            inner,
            cipher,
            master_key,
            enc_key,
            enc_nonce: [0u8; 12],
            write_buf: salt, // First write flushes the salt
            write_pos: 0,
            dec_key: None,
            dec_nonce: [0u8; 12],
            read_state: ReadState::ReadingSalt {
                buf: vec![0u8; cipher.salt_len()],
                pos: 0,
            },
        }
    }

    fn encrypt_chunk(&mut self, plaintext: &[u8]) -> io::Result<()> {
        debug_assert!(plaintext.len() <= MAX_PAYLOAD_LEN);
        let len_u16 = plaintext.len() as u16;
        let mut len_block = len_u16.to_be_bytes().to_vec();
        self.enc_key.encrypt_in_place(&self.enc_nonce, &mut len_block)?;
        increment_nonce(&mut self.enc_nonce);

        let mut payload_block = plaintext.to_vec();
        self.enc_key
            .encrypt_in_place(&self.enc_nonce, &mut payload_block)?;
        increment_nonce(&mut self.enc_nonce);

        self.write_buf.extend_from_slice(&len_block);
        self.write_buf.extend_from_slice(&payload_block);
        Ok(())
    }

    fn poll_flush_write_buf(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SS underlying stream closed",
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

impl AsyncRead for SsAeadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.read_state {
                ReadState::Yielding { buf, pos } => {
                    let remaining = &buf[*pos..];
                    let to_copy = remaining.len().min(out.remaining());
                    out.put_slice(&remaining[..to_copy]);
                    *pos += to_copy;
                    if *pos >= buf.len() {
                        this.read_state = ReadState::ReadingLen {
                            buf: [0u8; 2 + TAG_LEN],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::ReadingSalt { buf, pos } => {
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
                    let subkey = derive_subkey(&this.master_key, buf, this.cipher.key_len());
                    this.dec_key = Some(AeadKey::new(this.cipher, &subkey));
                    this.read_state = ReadState::ReadingLen {
                        buf: [0u8; 2 + TAG_LEN],
                        pos: 0,
                    };
                }
                ReadState::ReadingLen { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated SS length chunk",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let mut len_vec = buf.to_vec();
                    let dec_key = this.dec_key.as_ref().ok_or_else(||io::Error::new(io::ErrorKind::InvalidData, "missing SS response key"))?;
                    dec_key.decrypt_in_place(&this.dec_nonce, &mut len_vec)?;
                    increment_nonce(&mut this.dec_nonce);
                    let payload_len =
                        (u16::from_be_bytes([len_vec[0], len_vec[1]]) & 0x3FFF) as usize;
                    this.read_state = ReadState::ReadingPayload {
                        buf: vec![0u8; payload_len + TAG_LEN],
                        pos: 0,
                    };
                }
                ReadState::ReadingPayload { buf, pos } => {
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
                                        "truncated SS payload chunk",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let mut payload = std::mem::take(buf);
                    let dec_key = this.dec_key.as_ref().ok_or_else(||io::Error::new(io::ErrorKind::InvalidData, "missing SS response key"))?;
                    dec_key.decrypt_in_place(&this.dec_nonce, &mut payload)?;
                    increment_nonce(&mut this.dec_nonce);
                    this.read_state = ReadState::Yielding {
                        buf: payload,
                        pos: 0,
                    };
                }
            }
        }
    }
}

impl AsyncWrite for SsAeadStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_flush_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(MAX_PAYLOAD_LEN);
        if let Err(e) = this.encrypt_chunk(&buf[..chunk_len]) {
            return Poll::Ready(Err(e));
        }
        // Best-effort flush right away
        let _ = this.poll_flush_write_buf(cx);
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn derive_ss2022_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut input = Vec::with_capacity(psk.len() + salt.len());
    input.extend_from_slice(psk);
    input.extend_from_slice(salt);
    let derived = blake3::derive_key(SS2022_SUBKEY_CONTEXT, &input);
    derived[..key_len].to_vec()
}

fn decode_ss2022_psk(password: &str, key_len: usize) -> io::Result<Vec<u8>> {
    // Support single PSK or multi-user `iPSK:uPSK` (use the last key as session PSK)
    let last = password.trim().rsplit(':').next().unwrap_or(password.trim());
    let decoded = STANDARD
        .decode(last)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SS-2022 base64 key: {e}")))?;
    if decoded.len() < key_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("SS-2022 key too short: expected {key_len} bytes, got {}", decoded.len()),
        ));
    }
    Ok(decoded[..key_len].to_vec())
}

pub async fn connect_shadowsocks_over(
    stream: BoxStream,
    cipher_name: &str,
    password: &str,
    target: &Target,
) -> io::Result<BoxStream> {
    let cipher = SsCipher::parse(cipher_name)?;
    if cipher.is_2022() {
        return connect_ss2022_over(stream, cipher, password, target).await;
    }
    let mut ss = SsAeadStream::new(stream, cipher, password);

    let mut header = Vec::with_capacity(64);
    encode_socks_addr(&mut header, target)?;
    ss.write_all(&header).await?;
    ss.flush().await?;

    Ok(Box::new(ss))
}

async fn connect_ss2022_over(
    mut stream: BoxStream,
    cipher: SsCipher,
    password: &str,
    target: &Target,
) -> io::Result<BoxStream> {
    let key_len = cipher.key_len();
    let psk = decode_ss2022_psk(password, key_len)?;
    let mut salt = vec![0u8; key_len];
    rand::thread_rng().fill_bytes(&mut salt);

    let subkey = derive_ss2022_subkey(&psk, &salt, key_len);
    let enc_key = AeadKey::new(cipher, &subkey);
    let mut enc_nonce = [0u8; 12];

    // Variable header: ATYP + ADDR + PORT + padding_len(u16 BE) + padding
    let mut var_hdr = Vec::with_capacity(64);
    encode_socks_addr(&mut var_hdr, target)?;
    // SIP022 requires nonempty padding when this header contains no payload.
    let mut padding = [0; 16];
    rand::thread_rng().fill_bytes(&mut padding);
    var_hdr.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    var_hdr.extend_from_slice(&padding);

    // Fixed header (11 bytes): type(0=client) + timestamp(u64 BE) + var_hdr_len(u16 BE)
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut fixed_hdr = Vec::with_capacity(11 + TAG_LEN);
    fixed_hdr.push(0x00);
    fixed_hdr.extend_from_slice(&ts.to_be_bytes());
    fixed_hdr.extend_from_slice(&(var_hdr.len() as u16).to_be_bytes());

    enc_key.encrypt_in_place(&enc_nonce, &mut fixed_hdr)?;
    increment_nonce(&mut enc_nonce);

    enc_key.encrypt_in_place(&enc_nonce, &mut var_hdr)?;
    increment_nonce(&mut enc_nonce);

    let mut init = Vec::with_capacity(salt.len() + fixed_hdr.len() + var_hdr.len());
    init.extend_from_slice(&salt);
    init.extend_from_slice(&fixed_hdr);
    init.extend_from_slice(&var_hdr);
    stream.write_all(&init).await?;
    stream.flush().await?;

    Ok(Box::new(Ss2022Stream {
        inner: stream,
        cipher,
        psk,
        enc_key,
        enc_nonce,
        write_buf: Vec::new(),
        write_pos: 0,
        dec_key: None,
        dec_nonce: [0u8; 12],
        read_state: Ss2022ReadState::Salt {
            buf: vec![0u8; key_len],
            pos: 0,
        },
    }))
}

enum Ss2022ReadState {
    Salt { buf: Vec<u8>, pos: usize },
    RespFixedHeader { buf: Vec<u8>, pos: usize },
    ChunkLen { buf: [u8; 2 + TAG_LEN], pos: usize },
    ChunkPayload { buf: Vec<u8>, pos: usize },
    Yielding { buf: Vec<u8>, pos: usize },
}

struct Ss2022Stream {
    inner: BoxStream,
    cipher: SsCipher,
    psk: Vec<u8>,
    enc_key: AeadKey,
    enc_nonce: [u8; 12],
    write_buf: Vec<u8>,
    write_pos: usize,
    dec_key: Option<AeadKey>,
    dec_nonce: [u8; 12],
    read_state: Ss2022ReadState,
}

impl Ss2022Stream {
    fn poll_flush_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SS-2022 stream closed",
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

impl AsyncRead for Ss2022Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.read_state {
                Ss2022ReadState::Yielding { buf, pos } => {
                    let rem = &buf[*pos..];
                    let n = rem.len().min(out.remaining());
                    out.put_slice(&rem[..n]);
                    *pos += n;
                    if *pos >= buf.len() {
                        this.read_state = Ss2022ReadState::ChunkLen {
                            buf: [0u8; 2 + TAG_LEN],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                Ss2022ReadState::Salt { buf, pos } => {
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
                    let subkey = derive_ss2022_subkey(&this.psk, buf, this.cipher.key_len());
                    this.dec_key = Some(AeadKey::new(this.cipher, &subkey));
                    // Server fixed response header: type(1) + ts(8) + req_salt(key_len) + init_len(2) + tag(16)
                    let fixed_len = 1 + 8 + this.cipher.key_len() + 2 + TAG_LEN;
                    this.read_state = Ss2022ReadState::RespFixedHeader {
                        buf: vec![0u8; fixed_len],
                        pos: 0,
                    };
                }
                Ss2022ReadState::RespFixedHeader { buf, pos } => {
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
                                        "truncated SS-2022 response header",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let mut dec = std::mem::take(buf);
                    let dk = this.dec_key.as_ref().ok_or_else(||io::Error::new(io::ErrorKind::InvalidData, "missing SS response key"))?;
                    dk.decrypt_in_place(&this.dec_nonce, &mut dec)?;
                    increment_nonce(&mut this.dec_nonce);
                    let init_len = u16::from_be_bytes([dec[dec.len() - 2], dec[dec.len() - 1]]) as usize;
                    if init_len > 0 {
                        this.read_state = Ss2022ReadState::ChunkPayload {
                            buf: vec![0u8; init_len + TAG_LEN],
                            pos: 0,
                        };
                    } else {
                        this.read_state = Ss2022ReadState::ChunkLen {
                            buf: [0u8; 2 + TAG_LEN],
                            pos: 0,
                        };
                    }
                }
                Ss2022ReadState::ChunkLen { buf, pos } => {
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
                    let mut len_vec = buf.to_vec();
                    let dk = this.dec_key.as_ref().ok_or_else(||io::Error::new(io::ErrorKind::InvalidData, "missing SS response key"))?;
                    dk.decrypt_in_place(&this.dec_nonce, &mut len_vec)?;
                    increment_nonce(&mut this.dec_nonce);
                    let payload_len = u16::from_be_bytes([len_vec[0], len_vec[1]]) as usize;
                    this.read_state = Ss2022ReadState::ChunkPayload {
                        buf: vec![0u8; payload_len + TAG_LEN],
                        pos: 0,
                    };
                }
                Ss2022ReadState::ChunkPayload { buf, pos } => {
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
                                        "truncated SS-2022 payload",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let mut payload = std::mem::take(buf);
                    let dk = this.dec_key.as_ref().ok_or_else(||io::Error::new(io::ErrorKind::InvalidData, "missing SS response key"))?;
                    dk.decrypt_in_place(&this.dec_nonce, &mut payload)?;
                    increment_nonce(&mut this.dec_nonce);
                    this.read_state = Ss2022ReadState::Yielding {
                        buf: payload,
                        pos: 0,
                    };
                }
            }
        }
    }
}

impl AsyncWrite for Ss2022Stream {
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
        let n = buf.len().min(MAX_PAYLOAD_LEN);
        let mut len_block = (n as u16).to_be_bytes().to_vec();
        this.enc_key.encrypt_in_place(&this.enc_nonce, &mut len_block)?;
        increment_nonce(&mut this.enc_nonce);
        let mut payload_block = buf[..n].to_vec();
        this.enc_key.encrypt_in_place(&this.enc_nonce, &mut payload_block)?;
        increment_nonce(&mut this.enc_nonce);
        this.write_buf.extend_from_slice(&len_block);
        this.write_buf.extend_from_slice(&payload_block);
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

#[allow(dead_code)]
#[cfg(feature="full")]
pub async fn connect_shadowsocks(
    server: &str,
    port: u16,
    cipher_name: &str,
    password: &str,
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let tcp = connect_tcp(server, port, dns).await?;
    connect_shadowsocks_over(Box::new(tcp), cipher_name, password, target).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    #[tokio::test]
    async fn ss2022_request_with_no_initial_payload_has_padding() {
        let (client, mut server) = duplex(4096);
        let cipher = SsCipher::Blake3Aes128Gcm;
        let psk = [42; 16];
        let target = Target::new("127.0.0.1", 8080).unwrap();
        let _stream = connect_ss2022_over(Box::new(client), cipher, &STANDARD.encode(psk), &target)
            .await
            .unwrap();
        let mut salt = [0; 16];
        server.read_exact(&mut salt).await.unwrap();
        let key = AeadKey::new(cipher, &derive_ss2022_subkey(&psk, &salt, 16));
        let mut nonce = [0; 12];
        let mut fixed = vec![0; 11 + TAG_LEN];
        server.read_exact(&mut fixed).await.unwrap();
        key.decrypt_in_place(&nonce, &mut fixed).unwrap();
        increment_nonce(&mut nonce);
        let len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
        let mut variable = vec![0; len + TAG_LEN];
        server.read_exact(&mut variable).await.unwrap();
        key.decrypt_in_place(&nonce, &mut variable).unwrap();
        let padding = u16::from_be_bytes([variable[7], variable[8]]) as usize;
        assert!(padding > 0, "SIP022 forbids an empty request with zero padding");
        assert_eq!(variable.len(), 9 + padding);
    }

    #[tokio::test]
    async fn shadowsocks_aead_roundtrip() {
        for cipher in [
            SsCipher::Aes128Gcm,
            SsCipher::Aes256Gcm,
            SsCipher::ChaCha20Poly1305,
        ] {
            let (a, b) = duplex(65536);
            let mut client = SsAeadStream::new(Box::new(a), cipher, "hunter2-secret");
            let mut server = SsAeadStream::new(Box::new(b), cipher, "hunter2-secret");

            let msg = b"hello avenroute shadowsocks aead!";
            client.write_all(msg).await.unwrap();
            client.flush().await.unwrap();

            let mut recv = vec![0u8; msg.len()];
            server.read_exact(&mut recv).await.unwrap();
            assert_eq!(recv, msg);

            let reply = b"ack from server";
            server.write_all(reply).await.unwrap();
            server.flush().await.unwrap();

            let mut recv2 = vec![0u8; reply.len()];
            client.read_exact(&mut recv2).await.unwrap();
            assert_eq!(recv2, reply);
        }
    }
}
