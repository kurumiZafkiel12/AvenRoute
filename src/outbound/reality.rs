use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::PublicKey;

use crate::outbound::tls::BoxStream;

const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const TLS_RECORD_ALERT: u8 = 21;
const TLS_RECORD_HANDSHAKE: u8 = 22;
const TLS_RECORD_APPLICATION_DATA: u8 = 23;
const MAX_TLS_PLAINTEXT: usize = 16384;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Cipher {
    fn from_id(id: u16) -> io::Result<Self> {
        match id {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported Reality TLS 1.3 cipher suite 0x{other:04x}"),
            )),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }
}

#[expect(clippy::large_enum_variant, reason="Keep existing inline protocol state without adding heap allocations")]
enum TrafficKey {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha20(ChaCha20Poly1305),
}

impl TrafficKey {
    fn new(cipher: Tls13Cipher, key: &[u8]) -> Self {
        match cipher {
            Tls13Cipher::Aes128GcmSha256 => Self::Aes128(Aes128Gcm::new_from_slice(key).unwrap()),
            Tls13Cipher::Aes256GcmSha384 => Self::Aes256(Aes256Gcm::new_from_slice(key).unwrap()),
            Tls13Cipher::ChaCha20Poly1305Sha256 => {
                Self::ChaCha20(ChaCha20Poly1305::new_from_slice(key).unwrap())
            }
        }
    }

    fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> io::Result<()> {
        let res = match self {
            Self::Aes128(c) => c.encrypt_in_place(nonce.into(), aad, buf),
            Self::Aes256(c) => c.encrypt_in_place(nonce.into(), aad, buf),
            Self::ChaCha20(c) => c.encrypt_in_place(nonce.into(), aad, buf),
        };
        res.map_err(|_| io::Error::other("TLS 1.3 encrypt failed"))
    }

    fn decrypt(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> io::Result<()> {
        let res = match self {
            Self::Aes128(c) => c.decrypt_in_place(nonce.into(), aad, buf),
            Self::Aes256(c) => c.decrypt_in_place(nonce.into(), aad, buf),
            Self::ChaCha20(c) => c.decrypt_in_place(nonce.into(), aad, buf),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 decrypt failed"))
    }
}

struct TrafficState {
    key: TrafficKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficState {
    fn from_secret(cipher: Tls13Cipher, secret: &[u8]) -> Self {
        let key_bytes = hkdf_expand_label(cipher, secret, b"key", b"", cipher.key_len());
        let iv_bytes = hkdf_expand_label(cipher, secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Self {
            key: TrafficKey::new(cipher, &key_bytes),
            iv,
            seq: 0,
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        nonce
    }

    fn seal_record(&mut self, content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut body = Vec::with_capacity(plaintext.len() + 1 + 16);
        body.extend_from_slice(plaintext);
        body.push(content_type);
        let out_len = (body.len() + 16) as u16;
        let aad = [
            TLS_RECORD_APPLICATION_DATA,
            0x03,
            0x03,
            (out_len >> 8) as u8,
            out_len as u8,
        ];
        let nonce = self.next_nonce();
        self.key.encrypt(&nonce, &aad, &mut body)?;
        let mut rec = Vec::with_capacity(5 + body.len());
        rec.extend_from_slice(&aad);
        rec.extend_from_slice(&body);
        Ok(rec)
    }

    fn open_record(&mut self, header: [u8; 5], ciphertext: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let mut buf = ciphertext.to_vec();
        let nonce = self.next_nonce();
        self.key.decrypt(&nonce, &header, &mut buf)?;
        while buf.last() == Some(&0) {
            buf.pop();
        }
        let ct = buf.pop().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "empty TLS 1.3 inner plaintext")
        })?;
        Ok((ct, buf))
    }
}

pub fn decode_reality_pubkey(raw: &str) -> io::Result<[u8; 32]> {
    let trimmed = raw.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid reality public-key: {e}"),
            )
        })?;
    if bytes.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reality public-key must be 32 bytes",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_short_id(raw: Option<&str>) -> io::Result<[u8; 8]> {
    let mut out = [0u8; 8];
    let Some(hex) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(out);
    };
    if hex.len() > 16 || hex.len() % 2 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reality short-id must be even hex up to 16 chars",
        ));
    }
    for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(pair)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid short-id hex"))?;
        out[i] = u8::from_str_radix(s, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid short-id hex"))?;
    }
    Ok(out)
}

/// Clean entry point using StaticSecret for dual ECDH (Reality auth + TLS 1.3 key_share).
pub async fn connect_reality(
    stream: BoxStream,
    sni: &str,
    public_key_b64: &str,
    short_id_hex: Option<&str>,
    alpn: &[String],
    fingerprint: Option<&str>,
) -> io::Result<BoxStream> {
    Ok(Box::new(
        connect_reality_stream(stream, sni, public_key_b64, short_id_hex, alpn, fingerprint).await?,
    ))
}

pub(super) async fn connect_reality_stream(
    mut stream: BoxStream,
    sni: &str,
    public_key_b64: &str,
    short_id_hex: Option<&str>,
    alpn: &[String],
    fingerprint: Option<&str>,
) -> io::Result<RealityTlsStream> {
    let server_static_pub = PublicKey::from(decode_reality_pubkey(public_key_b64)?);
    let short_id = decode_short_id(short_id_hex)?;

    let mut raw_secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw_secret);
    let eph_secret = x25519_dalek::StaticSecret::from(raw_secret);
    let eph_public = PublicKey::from(&eph_secret);

    let reality_shared = eph_secret.diffie_hellman(&server_static_pub);
    if !reality_shared.was_contributory() {
        return Err(reality_identity_error());
    }

    let mut client_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_random);

    let (client_hello_hs, auth_key) = build_reality_client_hello(
        &client_random,
        eph_public.as_bytes(),
        reality_shared.as_bytes(),
        &short_id,
        sni,
        alpn,
        fingerprint,
    )?;

    let mut ch_record = Vec::with_capacity(5 + client_hello_hs.len());
    ch_record.push(TLS_RECORD_HANDSHAKE);
    ch_record.extend_from_slice(&[0x03, 0x01]);
    ch_record.extend_from_slice(&(client_hello_hs.len() as u16).to_be_bytes());
    ch_record.extend_from_slice(&client_hello_hs);
    stream.write_all(&ch_record).await?;
    stream.flush().await?;

    let (sh_ct, sh_payload) = read_tls_record(&mut stream).await?;
    if sh_ct != TLS_RECORD_HANDSHAKE || sh_payload.len() < 4 || sh_payload[0] != 0x02 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Reality: expected TLS 1.3 ServerHello",
        ));
    }
    let sh_len = ((sh_payload[1] as usize) << 16)
        | ((sh_payload[2] as usize) << 8)
        | (sh_payload[3] as usize);
    let server_hello_hs = sh_payload[..4 + sh_len.min(sh_payload.len() - 4)].to_vec();
    let (cipher, server_eph_pub) = parse_server_hello(&server_hello_hs)?;

    let tls_shared = eph_secret.diffie_hellman(&PublicKey::from(server_eph_pub));
    if !tls_shared.was_contributory() {
        return Err(reality_identity_error());
    }

    // TLS 1.3 Key Schedule (RFC 8446 Section 7.1)
    let mut transcript = Vec::with_capacity(client_hello_hs.len() + server_hello_hs.len() + 2048);
    transcript.extend_from_slice(&client_hello_hs);
    transcript.extend_from_slice(&server_hello_hs);

    let zeros = vec![0u8; cipher.hash_len()];
    let early_secret = hkdf_extract(cipher, &zeros, &zeros);
    let empty_hash = transcript_hash(cipher, b"");
    let derived1 = hkdf_expand_label(
        cipher,
        &early_secret,
        b"derived",
        &empty_hash,
        cipher.hash_len(),
    );
    let handshake_secret = hkdf_extract(cipher, &derived1, tls_shared.as_bytes());

    let ch_sh_hash = transcript_hash(cipher, &transcript);
    let client_hs_secret = hkdf_expand_label(
        cipher,
        &handshake_secret,
        b"c hs traffic",
        &ch_sh_hash,
        cipher.hash_len(),
    );
    let server_hs_secret = hkdf_expand_label(
        cipher,
        &handshake_secret,
        b"s hs traffic",
        &ch_sh_hash,
        cipher.hash_len(),
    );

    let mut client_hs_state = TrafficState::from_secret(cipher, &client_hs_secret);
    let mut server_hs_state = TrafficState::from_secret(cipher, &server_hs_secret);

    // Read encrypted server handshake flight until Finished (0x14)
    let mut hs_buf = Vec::new();
    let mut saw_server_finished = false;
    let mut authenticated_key = None;
    let mut verified_signature = false;
    while !saw_server_finished {
        let (ct, payload) = read_tls_record(&mut stream).await?;
        match ct {
            TLS_RECORD_CHANGE_CIPHER_SPEC => continue,
            TLS_RECORD_ALERT => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "Reality: TLS alert during handshake",
                ));
            }
            TLS_RECORD_APPLICATION_DATA => {
                let hdr = [
                    ct,
                    0x03,
                    0x03,
                    (payload.len() >> 8) as u8,
                    payload.len() as u8,
                ];
                let (inner_ct, plain) = server_hs_state.open_record(hdr, &payload)?;
                if inner_ct == TLS_RECORD_HANDSHAKE {
                    if transcript.len() + hs_buf.len() + plain.len() > 256 * 1024 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "REALITY handshake exceeds size limit",
                        ));
                    }
                    hs_buf.extend_from_slice(&plain);
                    while hs_buf.len() >= 4 {
                        let msg_type = hs_buf[0];
                        let msg_len = ((hs_buf[1] as usize) << 16)
                            | ((hs_buf[2] as usize) << 8)
                            | (hs_buf[3] as usize);
                        if hs_buf.len() < 4 + msg_len {
                            break;
                        }
                        let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
                        if msg_type == 11 {
                            if authenticated_key.is_some() {
                                return Err(reality_identity_error());
                            }
                            authenticated_key =
                                Some(verify_reality_leaf(tls_leaf(&msg[4..])?, &auth_key)?);
                        } else if msg_type == 15 {
                            let key = authenticated_key
                                .as_ref()
                                .ok_or_else(reality_identity_error)?;
                            if verified_signature {
                                return Err(reality_identity_error());
                            }
                            verify_reality_signature(cipher, key, &transcript, &msg[4..])?;
                            verified_signature = true;
                        }
                        if msg_type == 0x14 {
                            if !verified_signature {
                                return Err(reality_identity_error());
                            }
                            verify_server_finished(
                                cipher,
                                &server_hs_secret,
                                &transcript,
                                &msg[4..],
                            )?;
                            transcript.extend_from_slice(&msg);
                            saw_server_finished = true;
                            break;
                        }
                        transcript.extend_from_slice(&msg);
                    }
                }
            }
            _ => {}
        }
    }

    // Derive application traffic secrets
    let derived2 = hkdf_expand_label(
        cipher,
        &handshake_secret,
        b"derived",
        &empty_hash,
        cipher.hash_len(),
    );
    let master_secret = hkdf_extract(cipher, &derived2, &zeros);
    let sf_hash = transcript_hash(cipher, &transcript);

    let client_app_secret = hkdf_expand_label(
        cipher,
        &master_secret,
        b"c ap traffic",
        &sf_hash,
        cipher.hash_len(),
    );
    let server_app_secret = hkdf_expand_label(
        cipher,
        &master_secret,
        b"s ap traffic",
        &sf_hash,
        cipher.hash_len(),
    );

    // Send dummy ChangeCipherSpec + Client Finished
    let finished_key = hkdf_expand_label(
        cipher,
        &client_hs_secret,
        b"finished",
        b"",
        cipher.hash_len(),
    );
    let verify_data = compute_hmac(cipher, &finished_key, &sf_hash);
    let mut finished_msg = Vec::with_capacity(4 + verify_data.len());
    finished_msg.push(0x14);
    finished_msg.push(0);
    finished_msg.push((verify_data.len() >> 8) as u8);
    finished_msg.push(verify_data.len() as u8);
    finished_msg.extend_from_slice(&verify_data);

    let enc_finished = client_hs_state.seal_record(TLS_RECORD_HANDSHAKE, &finished_msg)?;
    let mut flight = Vec::with_capacity(6 + enc_finished.len());
    flight.extend_from_slice(&[TLS_RECORD_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    flight.extend_from_slice(&enc_finished);
    stream.write_all(&flight).await?;
    stream.flush().await?;

    Ok(RealityTlsStream {
        inner: stream,
        read_state: TrafficState::from_secret(cipher, &server_app_secret),
        write_state: TrafficState::from_secret(cipher, &client_app_secret),
        rec_hdr: [0u8; 5],
        rec_hdr_pos: 0,
        rec_body: Vec::new(),
        rec_body_pos: 0,
        plain_buf: Vec::new(),
        plain_pos: 0,
        write_buf: Vec::new(),
        write_pos: 0,
        raw_read: false,
    })
}

fn extension(bytes: &mut Vec<u8>, id: u16, content: &[u8]) {
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&(content.len() as u16).to_be_bytes());
    bytes.extend_from_slice(content);
}

fn vector16(bytes: &mut Vec<u8>, values: &[u16]) {
    bytes.extend_from_slice(&((values.len() * 2) as u16).to_be_bytes());
    for value in values {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
}

fn name_extension(exts: &mut Vec<u8>, sni: &str) {
    if !sni.is_empty() {
        let mut entry = Vec::with_capacity(5 + sni.len());
        entry.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
        entry.push(0);
        entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        entry.extend_from_slice(sni.as_bytes());
        extension(exts, 0, &entry);
    }
}

fn alpn_extension(exts: &mut Vec<u8>, protocols: &[String]) {
    let mut list = vec![0, 0];
    for protocol in protocols {
        list.push(protocol.len() as u8);
        list.extend_from_slice(protocol.as_bytes());
    }
    if list.len() > 2 {
        let n = (list.len() - 2) as u16;
        list[..2].copy_from_slice(&n.to_be_bytes());
        extension(exts, 16, &list);
    }
}

fn key_share(exts: &mut Vec<u8>, grease: Option<u16>, public: &[u8; 32]) {
    let mut shares = Vec::with_capacity(43);
    shares.extend_from_slice(&(if grease.is_some() { 41u16 } else { 36 }).to_be_bytes());
    if let Some(group) = grease {
        shares.extend_from_slice(&group.to_be_bytes());
        shares.extend_from_slice(&[0, 1, 0]);
    }
    shares.extend_from_slice(&[0, 29, 0, 32]);
    shares.extend_from_slice(public);
    extension(exts, 51, &shares);
}

fn grease(nibble: u8) -> u16 {
    u16::from(nibble & 15) * 0x1010 + 0x0a0a
}

fn chrome_extensions(exts: &mut Vec<u8>, sni: &str, alpn: &[String], public: &[u8; 32]) {
    let random: [u8; 4] = rand::random();
    let group = grease(random[0]);
    let version = grease(random[1]);
    let first = grease(random[2]);
    let second = grease(if grease(random[3]) == first { random[3] ^ 1 } else { random[3] });
    extension(exts, first, &[]);
    name_extension(exts, sni);
    extension(exts, 23, &[]);
    extension(exts, 0xff01, &[0]);
    let mut groups = Vec::new();
    vector16(&mut groups, &[group, 29, 23, 24]);
    extension(exts, 10, &groups);
    extension(exts, 11, &[1, 0]);
    extension(exts, 35, &[]);
    alpn_extension(exts, alpn);
    extension(exts, 5, &[1, 0, 0, 0, 0]);
    let mut signatures = Vec::new();
    vector16(&mut signatures, &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]);
    extension(exts, 13, &signatures);
    extension(exts, 18, &[]);
    key_share(exts, Some(group), public);
    extension(exts, 45, &[1, 1]);
    let [hi, lo] = version.to_be_bytes();
    extension(exts, 43, &[6, hi, lo, 3, 4, 3, 3]);
    extension(exts, 27, &[2, 0, 2]); // Brotli certificate compression advertisement.
    if alpn.iter().any(|proto| proto == "h2") {
        extension(exts, 0x4469, &[0, 3, 2, b'h', b'2']);
    }
    extension(exts, second, &[0]);
}

fn build_reality_client_hello(
    client_random: &[u8; 32],
    eph_pub: &[u8; 32],
    reality_shared: &[u8; 32],
    short_id: &[u8; 8],
    sni: &str,
    alpn: &[String],
    fingerprint: Option<&str>,
) -> io::Result<(Vec<u8>, [u8; 32])> {
    let chrome = match fingerprint.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        None | Some("" | "auto" | "native") => false,
        Some("chrome" | "chrome102") => true,
        Some(_) => return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported REALITY client-fingerprint")),
    };
    let defaults = ["h2".to_owned(), "http/1.1".to_owned()];
    let alpn = if chrome && alpn.is_empty() { &defaults[..] } else { alpn };
    if sni.len() > 253
        || alpn.iter().any(|proto| proto.is_empty() || proto.len() > 255)
        || alpn.iter().map(|proto| proto.len() + 1).sum::<usize>() > 4096
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid REALITY SNI or ALPN length"));
    }
    let hk = Hkdf::<Sha256>::new(Some(&client_random[..20]), reality_shared);
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| io::Error::other("Reality HKDF expand failed"))?;

    let mut body = Vec::with_capacity(512);
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(client_random);
    body.push(32);
    let session_id_offset_in_body = body.len();
    body.extend_from_slice(&[0; 32]);

    if chrome {
        vector16(&mut body, &[
            grease(rand::random()), 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
            0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ]);
    } else {
        vector16(&mut body, &[0x1301, 0x1302, 0x1303]);
    }
    body.extend_from_slice(&[1, 0]);

    let mut exts = Vec::with_capacity(256);
    if chrome {
        chrome_extensions(&mut exts, sni, alpn, eph_pub);
        let size = 4 + body.len() + 2 + exts.len();
        if (256..512).contains(&size) {
            let padding = (512 - size).saturating_sub(4).max(1);
            extension(&mut exts, 21, &vec![0; padding]);
        }
    } else {
        name_extension(&mut exts, sni);
        extension(&mut exts, 10, &[0, 2, 0, 29]);
        let mut signatures = Vec::new();
        vector16(&mut signatures, &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0807]);
        extension(&mut exts, 13, &signatures);
        alpn_extension(&mut exts, alpn);
        extension(&mut exts, 43, &[2, 3, 4]);
        key_share(&mut exts, None, eph_pub);
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Wrap handshake header: type=0x01 + 3-byte len
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    hs.push((body.len() >> 16) as u8);
    hs.push((body.len() >> 8) as u8);
    hs.push(body.len() as u8);
    hs.extend_from_slice(&body);

    // Encrypt 16-byte Reality payload into the 32-byte SessionID field
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut session_plain = Vec::with_capacity(32);
    session_plain.extend_from_slice(&[1, 8, 0, 0]); // Xray version 1.8.0
    session_plain.extend_from_slice(&now.to_be_bytes());
    session_plain.extend_from_slice(short_id);

    let aead = Aes256Gcm::new_from_slice(&auth_key).unwrap();
    let nonce: &[u8; 12] = client_random[20..32].try_into().unwrap();
    aead.encrypt_in_place(nonce.into(), &hs, &mut session_plain)
        .map_err(|_| io::Error::other("Reality SessionID encrypt failed"))?;

    let sid_start = 4 + session_id_offset_in_body;
    hs[sid_start..sid_start + 32].copy_from_slice(&session_plain);

    Ok((hs, auth_key))
}

fn parse_server_hello(hs: &[u8]) -> io::Result<(Tls13Cipher, [u8; 32])> {
    if hs.len() < 4 + 2 + 32 + 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ServerHello",
        ));
    }
    let mut pos = 4 + 2 + 32;
    let sid_len = usize::from(hs[pos]);
    pos += 1 + sid_len;
    if pos + 5 > hs.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ServerHello cipher",
        ));
    }
    let suite_id = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
    let cipher = Tls13Cipher::from_id(suite_id)?;
    pos += 3; // cipher_suite (2) + compression (1)
    let exts_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let exts_end = (pos + exts_len).min(hs.len());
    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            break;
        }
        if ext_type == 0x0033 && ext_len >= 36 {
            let group = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let klen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            if group == 0x001d && klen == 32 && ext_len >= 4 + 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&hs[pos + 4..pos + 36]);
                return Ok((cipher, key));
            }
        }
        pos += ext_len;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "ServerHello missing X25519 key_share",
    ))
}

async fn read_tls_record(stream: &mut BoxStream) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}

fn transcript_hash(cipher: Tls13Cipher, data: &[u8]) -> Vec<u8> {
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => Sha384::digest(data).to_vec(),
        _ => Sha256::digest(data).to_vec(),
    }
}

fn hkdf_extract(cipher: Tls13Cipher, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
            prk.to_vec()
        }
        _ => {
            let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
            prk.to_vec()
        }
    }
}

fn hkdf_expand_label(
    cipher: Tls13Cipher,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; len];
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).expect("valid PRK");
            hk.expand(&info, &mut out).expect("valid expand");
        }
        _ => {
            let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid PRK");
            hk.expand(&info, &mut out).expect("valid expand");
        }
    }
    out
}

fn compute_hmac(cipher: Tls13Cipher, key: &[u8], data: &[u8]) -> Vec<u8> {
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key).unwrap();
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn reality_identity_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "REALITY server identity verification failed",
    )
}

fn tls_leaf(body: &[u8]) -> io::Result<&[u8]> {
    // TLS 1.3 server Certificate has an empty request context.
    if body.first() != Some(&0) {
        return Err(reality_identity_error());
    }
    let read_u24 = |bytes: &[u8]| {
        (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
    };
    let total = read_u24(body.get(1..4).ok_or_else(reality_identity_error)?);
    if total != body.len() - 4 {
        return Err(reality_identity_error());
    }
    let len = read_u24(body.get(4..7).ok_or_else(reality_identity_error)?);
    let tail = body.get(7 + len..).ok_or_else(reality_identity_error)?;
    let ext = tail.get(..2).ok_or_else(reality_identity_error)?;
    if tail.len() < 2 + usize::from(u16::from_be_bytes([ext[0], ext[1]])) {
        return Err(reality_identity_error());
    }
    Ok(&body[7..7 + len])
}

fn verify_reality_leaf(der: &[u8], auth_key: &[u8; 32]) -> io::Result<[u8; 32]> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (rest, cert) = X509Certificate::from_der(der).map_err(|_| reality_identity_error())?;
    let spki = cert.public_key();
    if !rest.is_empty()
        || spki.algorithm.algorithm.to_id_string() != "1.3.101.112"
        || spki.algorithm.parameters.is_some()
        || spki.subject_public_key.unused_bits != 0
        || cert.signature_value.unused_bits != 0
    {
        return Err(reality_identity_error());
    }
    let public: [u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| reality_identity_error())?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA512, auth_key);
    ring::hmac::verify(&key, &public, cert.signature_value.data.as_ref())
        .map_err(|_| reality_identity_error())?;
    Ok(public)
}

fn verify_reality_signature(
    cipher: Tls13Cipher,
    key: &[u8; 32],
    transcript: &[u8],
    body: &[u8],
) -> io::Result<()> {
    if body.len() != 68 || body[..4] != [8, 7, 0, 64] {
        return Err(reality_identity_error());
    }
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    signed.extend_from_slice(&transcript_hash(cipher, transcript));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(&signed, &body[4..])
        .map_err(|_| reality_identity_error())
}

fn verify_server_finished(
    cipher: Tls13Cipher,
    secret: &[u8],
    transcript: &[u8],
    received: &[u8],
) -> io::Result<()> {
    let key = hkdf_expand_label(cipher, secret, b"finished", b"", cipher.hash_len());
    let digest = transcript_hash(cipher, transcript);
    let verified = match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&key).unwrap();
            mac.update(&digest);
            mac.verify_slice(received)
        }
        _ => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
            mac.update(&digest);
            mac.verify_slice(received)
        }
    };
    verified.map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "REALITY TLS server Finished verification failed",
        )
    })
}

pub(super) struct RealityTlsStream {
    pub(super) raw_read: bool,
    inner: BoxStream,
    read_state: TrafficState,
    write_state: TrafficState,
    rec_hdr: [u8; 5],
    rec_hdr_pos: usize,
    rec_body: Vec<u8>,
    rec_body_pos: usize,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl RealityTlsStream {
    fn poll_flush_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Reality stream closed",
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

impl AsyncRead for RealityTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain_buf.len() {
                let rem = &this.plain_buf[this.plain_pos..];
                let n = rem.len().min(out.remaining());
                out.put_slice(&rem[..n]);
                this.plain_pos += n;
                if this.plain_pos >= this.plain_buf.len() {
                    this.plain_buf.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.raw_read {
                return Pin::new(&mut this.inner).poll_read(cx, out);
            }
            while this.rec_hdr_pos < 5 {
                let mut rb = ReadBuf::new(&mut this.rec_hdr[this.rec_hdr_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        this.rec_hdr_pos += n;
                    }
                }
            }

            let body_len = u16::from_be_bytes([this.rec_hdr[3], this.rec_hdr[4]]) as usize;
            if this.rec_body.len() != body_len {
                this.rec_body.resize(body_len, 0);
                this.rec_body_pos = 0;
            }
            while this.rec_body_pos < body_len {
                let mut rb = ReadBuf::new(&mut this.rec_body[this.rec_body_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Reality TLS record",
                            )));
                        }
                        this.rec_body_pos += n;
                    }
                }
            }

            let hdr = this.rec_hdr;
            let body = std::mem::take(&mut this.rec_body);
            this.rec_hdr_pos = 0;
            this.rec_body_pos = 0;

            if hdr[0] == TLS_RECORD_APPLICATION_DATA {
                let (inner_ct, plain) = this.read_state.open_record(hdr, &body)?;
                if inner_ct == TLS_RECORD_APPLICATION_DATA {
                    this.plain_buf = plain;
                    this.plain_pos = 0;
                } else if inner_ct == TLS_RECORD_ALERT {
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for RealityTlsStream {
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
        let n = buf.len().min(MAX_TLS_PLAINTEXT);
        let rec = this
            .write_state
            .seal_record(TLS_RECORD_APPLICATION_DATA, &buf[..n])?;
        this.write_buf = rec;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reality_leaf_is_bound_to_the_auth_key() {
        let leaf = include_bytes!("../../tests/fixtures/reality-ed25519.der");
        assert!(verify_reality_leaf(leaf, &[42; 32]).is_ok());
        assert!(verify_reality_leaf(leaf, &[43; 32]).is_err());
        let mut modified = leaf.to_vec();
        *modified.last_mut().unwrap() ^= 1;
        assert!(verify_reality_leaf(&modified, &[42; 32]).is_err());
        assert!(verify_reality_leaf(&leaf[..leaf.len() - 1], &[42; 32]).is_err());
    }

    #[test]
    fn certificate_verify_requires_the_authenticated_key_and_transcript() {
        use ring::signature::KeyPair;
        let cipher = Tls13Cipher::Aes128GcmSha256;
        let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let transcript = b"synthetic server handshake";
        let mut signed = vec![b' '; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend_from_slice(&Sha256::digest(transcript));
        let mut body = vec![8, 7, 0, 64];
        body.extend_from_slice(signer.sign(&signed).as_ref());
        let key = signer.public_key().as_ref().try_into().unwrap();
        assert!(verify_reality_signature(cipher, key, transcript, &body).is_ok());
        assert!(verify_reality_signature(cipher, key, b"other transcript", &body).is_err());
        assert!(verify_reality_signature(cipher, &[0; 32], transcript, &body).is_err());
        assert!(verify_reality_signature(cipher, key, transcript, &body[..67]).is_err());
    }

    #[test]
    fn server_finished_binds_handshake_transcript() {
        for cipher in [
            Tls13Cipher::Aes128GcmSha256,
            Tls13Cipher::Aes256GcmSha384,
            Tls13Cipher::ChaCha20Poly1305Sha256,
        ] {
            let secret = vec![3; cipher.hash_len()];
            let transcript = b"test handshake transcript";
            let key = hkdf_expand_label(cipher, &secret, b"finished", b"", cipher.hash_len());
            let tag = compute_hmac(cipher, &key, &transcript_hash(cipher, transcript));
            assert!(verify_server_finished(cipher, &secret, transcript, &tag).is_ok());
            assert!(
                verify_server_finished(cipher, &secret, b"different transcript", &tag).is_err()
            );
            assert!(
                verify_server_finished(cipher, &secret, transcript, &tag[..tag.len() - 1]).is_err()
            );
        }
    }

    #[test]
    fn reality_client_hello_session_id_decrypts_cleanly() {
        let server_secret = x25519_dalek::StaticSecret::from([7u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        let client_secret = x25519_dalek::StaticSecret::from([9u8; 32]);
        let client_pub = PublicKey::from(&client_secret);
        let shared = client_secret.diffie_hellman(&server_pub);
        let random = [0x42u8; 32];
        let short_id = decode_short_id(Some("0123456789abcdef")).unwrap();

        let (mut hs, auth_key) = build_reality_client_hello(
            &random,
            client_pub.as_bytes(),
            shared.as_bytes(),
            &short_id,
            "www.microsoft.com",
            &["h2".to_owned()],
            Some("chrome102"),
        )
        .unwrap();

        // Extract encrypted 32-byte SessionID and zero it for AAD verification
        let sid_offset = 4 + 2 + 32 + 1;
        let mut sid = hs[sid_offset..sid_offset + 32].to_vec();
        hs[sid_offset..sid_offset + 32].fill(0);

        let suites_offset = sid_offset + 32;
        assert_eq!(&hs[suites_offset..suites_offset + 2], &[0, 32]);
        let grease_id = u16::from_be_bytes(hs[suites_offset + 2..suites_offset + 4].try_into().unwrap());
        assert_eq!(grease_id & 0x0f0f, 0x0a0a);
        assert_eq!(&hs[suites_offset + 4..suites_offset + 10], &[0x13, 1, 0x13, 2, 0x13, 3]);
        let (native, _) = build_reality_client_hello(
            &random, client_pub.as_bytes(), shared.as_bytes(), &short_id,
            "www.microsoft.com", &["h2".to_owned()], None,
        ).unwrap();
        assert_eq!(&native[suites_offset..suites_offset + 4], &[0, 6, 0x13, 1]);
        assert_ne!(native, hs);

        // Derive the server-side key independently; REALITY uses all 32 bytes.
        let mut server_key = [0; 32];
        Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes())
            .expand(b"REALITY", &mut server_key)
            .unwrap();
        assert_eq!(auth_key.as_slice(), server_key.as_slice());
        let aead = Aes256Gcm::new_from_slice(&server_key).unwrap();
        let nonce: &[u8; 12] = random[20..32].try_into().unwrap();
        aead.decrypt_in_place(nonce.into(), &hs, &mut sid).unwrap();
        assert_eq!(&sid[8..16], &short_id);
    }
}
