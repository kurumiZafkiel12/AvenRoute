use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::dns::DnsResolver;
use crate::outbound::socks5::encode_socks_addr;
use crate::outbound::tls::{BoxStream, connect_tcp};
use crate::route::Target;

const TAG_LEN: usize = 16;
const MAX_PAYLOAD_LEN: usize = 0x3FFF; // 16383 bytes per SS AEAD spec
const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl SsCipher {
    pub fn parse(name: &str) -> io::Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Shadowsocks cipher: {other}"),
            )),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn salt_len(self) -> usize {
        self.key_len()
    }
}

enum AeadKey {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha20(ChaCha20Poly1305),
}

impl AeadKey {
    fn new(cipher: SsCipher, subkey: &[u8]) -> Self {
        match cipher {
            SsCipher::Aes128Gcm => Self::Aes128(Aes128Gcm::new_from_slice(subkey).unwrap()),
            SsCipher::Aes256Gcm => Self::Aes256(Aes256Gcm::new_from_slice(subkey).unwrap()),
            SsCipher::ChaCha20Poly1305 => {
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
        res.map_err(|_| io::Error::new(io::ErrorKind::Other, "SS AEAD encrypt failed"))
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
                    let dec_key = this.dec_key.as_ref().unwrap();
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
                    let dec_key = this.dec_key.as_ref().unwrap();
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

pub async fn connect_shadowsocks(
    server: &str,
    port: u16,
    cipher_name: &str,
    password: &str,
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let cipher = SsCipher::parse(cipher_name)?;
    let tcp = connect_tcp(server, port, dns).await?;
    let mut ss = SsAeadStream::new(Box::new(tcp), cipher, password);

    let mut header = Vec::with_capacity(64);
    encode_socks_addr(&mut header, target)?;
    ss.write_all(&header).await?;
    ss.flush().await?;

    Ok(Box::new(ss))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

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
