use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use sha2::Sha224;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use uuid::Uuid;

use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::outbound::hysteria2::{dial_quic, encode_quic_varint};
use crate::outbound::reality::connect_reality;
use crate::outbound::shadowsocks::SsCipher;
use crate::outbound::socks5::encode_socks_addr;
use crate::outbound::tls::{BoxStream, connect_tcp, wrap_tls};
use crate::outbound::tuic::encode_tuic_addr;
use crate::outbound::{vision, vless};
use crate::route::Target;

use super::{transport::Transport, vmess};

const UDP_PROXY_TIMEOUT: Duration = Duration::from_secs(6);

/// Send a single UDP datagram through an upstream proxy and await its reply (UDP-over-Proxy).
pub async fn exchange_udp_via_proxy(
    cfg: &ProxyConfig,
    target: &Target,
    payload: &[u8],
    dns: &DnsResolver,
) -> io::Result<Vec<u8>> {
    super::check_udp_enabled(cfg)?;
    super::check_dialer_proxy(cfg, true)?;
    let ptype = cfg.proxy_type.trim().to_ascii_lowercase();
    match ptype.as_str() {
        "ss" | "shadowsocks" => {
            let cipher = SsCipher::parse(cfg.cipher.as_deref().unwrap_or("aes-256-gcm"))?;
            let password = cfg.password.as_deref().unwrap_or_default();
            exchange_ss_udp(
                &cfg.server,
                cfg.port,
                cipher,
                password,
                target,
                payload,
                dns,
            )
            .await
        }
        "socks5" | "socks" => {
            exchange_socks5_udp(
                &cfg.server,
                cfg.port,
                cfg.username.as_deref(),
                cfg.password.as_deref(),
                target,
                payload,
                dns,
            )
            .await
        }
        "trojan" => {
            let password = cfg.password.as_deref().unwrap_or_default();
            exchange_trojan_udp(cfg, password, target, payload, dns).await
        }
        "vless" => {
            let uuid = cfg.uuid.as_deref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "VLESS UDP missing uuid")
            })?;
            exchange_vless_udp(cfg, uuid, target, payload, dns).await
        }
        "vmess" => {
            timeout(UDP_PROXY_TIMEOUT, vmess::exchange_udp(cfg, target, payload, dns)).await?
        }
        "hysteria2" | "hy2" => {
            let password = cfg.password.as_deref().unwrap_or_default();
            exchange_hysteria2_udp(cfg, password, target, payload, dns).await
        }
        "tuic" => {
            let uuid = cfg.uuid.as_deref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "TUIC UDP missing uuid")
            })?;
            let password = cfg.password.as_deref().unwrap_or_default();
            exchange_tuic_udp(cfg, uuid, password, target, payload, dns).await
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("UDP-over-Proxy not supported for `{other}`"),
        )),
    }
}

// --- Shadowsocks AEAD UDP (SIP004) ---

fn evp_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut h = Md5::new();
        if let Some(p) = prev {
            h.update(p);
        }
        h.update(password);
        let d: [u8; 16] = h.finalize().into();
        key.extend_from_slice(&d);
        prev = Some(d);
    }
    key.truncate(key_len);
    key
}

fn cipher_key_len(cipher: SsCipher) -> usize {
    cipher.key_len()
}

pub fn seal_ss_udp_packet(
    cipher: SsCipher,
    password: &str,
    target: &Target,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let key_len = cipher_key_len(cipher);
    let master = evp_key(password.as_bytes(), key_len);
    let mut salt = vec![0u8; key_len];
    rand::thread_rng().fill_bytes(&mut salt);

    let hk = Hkdf::<Sha1>::new(Some(&salt), &master);
    let mut subkey = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut subkey).map_err(|_|io::Error::other("invalid SS UDP subkey length"))?;

    let mut plain = Vec::with_capacity(64 + payload.len());
    encode_socks_addr(&mut plain, target)?;
    plain.extend_from_slice(payload);

    let nonce = [0u8; 12];
    match cipher {
        SsCipher::Aes128Gcm | SsCipher::Blake3Aes128Gcm => Aes128Gcm::new_from_slice(&subkey)
            .map_err(|_|io::Error::other("invalid SS UDP key length"))?
            .encrypt_in_place((&nonce).into(), b"", &mut plain),
        SsCipher::Aes256Gcm | SsCipher::Blake3Aes256Gcm => Aes256Gcm::new_from_slice(&subkey)
            .map_err(|_|io::Error::other("invalid SS UDP key length"))?
            .encrypt_in_place((&nonce).into(), b"", &mut plain),
        SsCipher::ChaCha20Poly1305 | SsCipher::Blake3ChaCha20Poly1305 => {
            ChaCha20Poly1305::new_from_slice(&subkey)
                .map_err(|_|io::Error::other("invalid SS UDP key length"))?
                .encrypt_in_place((&nonce).into(), b"", &mut plain)
        }
    }
    .map_err(|_| io::Error::other("SS UDP encrypt failed"))?;

    let mut pkt = Vec::with_capacity(salt.len() + plain.len());
    pkt.extend_from_slice(&salt);
    pkt.extend_from_slice(&plain);
    Ok(pkt)
}

pub fn open_ss_udp_packet(cipher: SsCipher, password: &str, packet: &[u8]) -> io::Result<Vec<u8>> {
    let key_len = cipher_key_len(cipher);
    if packet.len() < key_len + 16 + 7 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS UDP packet too short",
        ));
    }
    let master = evp_key(password.as_bytes(), key_len);
    let salt = &packet[..key_len];
    let hk = Hkdf::<Sha1>::new(Some(salt), &master);
    let mut subkey = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut subkey).map_err(|_|io::Error::other("invalid SS UDP subkey length"))?;

    let mut plain = packet[key_len..].to_vec();
    let nonce = [0u8; 12];
    match cipher {
        SsCipher::Aes128Gcm | SsCipher::Blake3Aes128Gcm => Aes128Gcm::new_from_slice(&subkey)
            .map_err(|_|io::Error::other("invalid SS UDP key length"))?
            .decrypt_in_place((&nonce).into(), b"", &mut plain),
        SsCipher::Aes256Gcm | SsCipher::Blake3Aes256Gcm => Aes256Gcm::new_from_slice(&subkey)
            .map_err(|_|io::Error::other("invalid SS UDP key length"))?
            .decrypt_in_place((&nonce).into(), b"", &mut plain),
        SsCipher::ChaCha20Poly1305 | SsCipher::Blake3ChaCha20Poly1305 => {
            ChaCha20Poly1305::new_from_slice(&subkey)
                .map_err(|_|io::Error::other("invalid SS UDP key length"))?
                .decrypt_in_place((&nonce).into(), b"", &mut plain)
        }
    }
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS UDP decrypt failed"))?;

    let hdr_len = socks_addr_len(&plain)?;
    Ok(plain[hdr_len..].to_vec())
}

fn socks_addr_len(buf: &[u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty socks addr",
        ));
    }
    let len = match buf[0] {
        1 => 1 + 4 + 2,
        3 => {
            if buf.len() < 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated domain addr",
                ));
            }
            1 + 1 + usize::from(buf[1]) + 2
        }
        4 => 1 + 16 + 2,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown socks atyp",
            ));
        }
    };
    if buf.len() < len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated socks addr",
        ));
    }
    Ok(len)
}

async fn exchange_ss_udp(
    server: &str,
    port: u16,
    cipher: SsCipher,
    password: &str,
    target: &Target,
    payload: &[u8],
    dns: &DnsResolver,
) -> io::Result<Vec<u8>> {
    let addrs = dns.resolve(server, port).await?;
    let remote = *addrs
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no SS server address"))?;
    let bind = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind).await?;
    crate::egress::bind(&sock,remote)?;
    sock.connect(remote).await?;

    let pkt = seal_ss_udp_packet(cipher, password, target, payload)?;
    timeout(UDP_PROXY_TIMEOUT, sock.send(&pkt))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SS UDP send timeout"))??;

    let mut resp = vec![0u8; 65535];
    let n = timeout(UDP_PROXY_TIMEOUT, sock.recv(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SS UDP recv timeout"))??;
    open_ss_udp_packet(cipher, password, &resp[..n])
}

// --- SOCKS5 UDP-over-Proxy ---

async fn exchange_socks5_udp(
    server: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target: &Target,
    payload: &[u8],
    dns: &DnsResolver,
) -> io::Result<Vec<u8>> {
    let mut ctrl = connect_tcp(server, port, dns).await?;
    let server_ip = ctrl.peer_addr()?.ip();

    if username.is_some() {
        ctrl.write_all(&[5, 2, 0, 2]).await?;
    } else {
        ctrl.write_all(&[5, 1, 0]).await?;
    }
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).await?;
    if g[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    if g[1] == 2 {
        let u = username.unwrap_or_default().as_bytes();
        let p = password.unwrap_or_default().as_bytes();
        let mut a = Vec::with_capacity(3 + u.len() + p.len());
        a.push(1);
        a.push(u.len() as u8);
        a.extend_from_slice(u);
        a.push(p.len() as u8);
        a.extend_from_slice(p);
        ctrl.write_all(&a).await?;
        let mut ar = [0u8; 2];
        ctrl.read_exact(&mut ar).await?;
        if ar[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 auth failed",
            ));
        }
    } else if g[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 auth rejected",
        ));
    }

    // Request UDP ASSOCIATE (CMD = 3)
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut head = [0u8; 4];
    ctrl.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("upstream SOCKS5 UDP ASSOCIATE failed: {}", head[1]),
        ));
    }
    let relay_ip: IpAddr = match head[3] {
        1 => {
            let mut b = [0u8; 4];
            ctrl.read_exact(&mut b).await?;
            let ip = Ipv4Addr::from(b);
            if ip.is_unspecified() {
                server_ip
            } else {
                IpAddr::V4(ip)
            }
        }
        4 => {
            let mut b = [0u8; 16];
            ctrl.read_exact(&mut b).await?;
            let ip = Ipv6Addr::from(b);
            if ip.is_unspecified() {
                server_ip
            } else {
                IpAddr::V6(ip)
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UDP relay atyp",
            ));
        }
    };
    let relay_port = ctrl.read_u16().await?;
    let relay_addr = SocketAddr::new(relay_ip, relay_port);

    let bind = if relay_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let udp = UdpSocket::bind(bind).await?;
    crate::egress::bind(&udp,relay_addr)?;
    udp.connect(relay_addr).await?;

    let mut pkt = Vec::with_capacity(32 + payload.len());
    pkt.extend_from_slice(&[0, 0, 0]);
    encode_socks_addr(&mut pkt, target)?;
    pkt.extend_from_slice(payload);
    timeout(UDP_PROXY_TIMEOUT, udp.send(&pkt))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 UDP send timeout"))??;

    let mut resp = vec![0u8; 65535];
    let n = timeout(UDP_PROXY_TIMEOUT, udp.recv(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 UDP recv timeout"))??;
    if n < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short SOCKS5 UDP reply",
        ));
    }
    let addr_len = socks_addr_len(&resp[3..n])?;
    Ok(resp[3 + addr_len..n].to_vec())
}

// --- Trojan UDP-over-TCP ---

async fn exchange_trojan_udp(
    cfg: &ProxyConfig,
    password: &str,
    target: &Target,
    payload: &[u8],
    dns: &DnsResolver,
) -> io::Result<Vec<u8>> {
    let transport = Transport::from_proxy(cfg)?;
    let alpn = transport.alpn(&cfg.alpn)?;
    let tcp = connect_tcp(&cfg.server, cfg.port, dns).await?;
    let sni = cfg.sni.as_deref().unwrap_or(&cfg.server);
    let base = wrap_tls(Box::new(tcp), sni, cfg.skip_cert_verify, &alpn).await?;
    let mut stream = transport.wrap(base, sni).await?;

    let digest = Sha224::digest(password.as_bytes());
    let mut hex = String::with_capacity(56);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }

    let mut req = Vec::with_capacity(128 + payload.len());
    req.extend_from_slice(hex.as_bytes());
    req.extend_from_slice(b"\r\n");
    req.push(0x03); // CMD = UDP ASSOCIATE
    encode_socks_addr(&mut req, target)?;
    req.extend_from_slice(b"\r\n");
    // Trojan UDP packet frame: socks_addr + be16(len) + \r\n + payload
    encode_socks_addr(&mut req, target)?;
    req.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(payload);
    stream.write_all(&req).await?;
    stream.flush().await?;

    // Read response frame: atyp + addr + port + be16(len) + \r\n + payload
    let atyp = timeout(UDP_PROXY_TIMEOUT, stream.read_u8())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Trojan UDP timeout"))??;
    match atyp {
        1 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        3 => {
            let l = usize::from(stream.read_u8().await?);
            let mut skip = vec![0u8; l + 2];
            stream.read_exact(&mut skip).await?;
        }
        4 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Trojan UDP atyp",
            ));
        }
    }
    let resp_len = usize::from(stream.read_u16().await?);
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    let mut out = vec![0u8; resp_len];
    stream.read_exact(&mut out).await?;
    Ok(out)
}

// --- VLESS UDP ---

async fn exchange_vless_udp(
    cfg: &ProxyConfig,
    uuid_str: &str,
    target: &Target,
    payload: &[u8],
    dns: &DnsResolver,
) -> io::Result<Vec<u8>> {
    let uuid = Uuid::parse_str(uuid_str.trim()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid VLESS UUID: {e}"),
        )
    })?;
    let transport = Transport::from_proxy(cfg)?;
    match cfg.flow.as_deref().map(str::trim).unwrap_or_default() {
        "" => {}
        vision::FLOW
            if matches!(transport, Transport::Tcp)
                && cfg
                    .reality_opts
                    .as_ref()
                    .and_then(|r| r.public_key.as_deref())
                    .is_some() =>
        {
            let frame = encode_xudp_request(target, payload)?;
            return timeout(UDP_PROXY_TIMEOUT, async {
                let tcp = connect_tcp(&cfg.server, cfg.port, dns).await?;
                let mut stream = vless::connect_vision_mux(Box::new(tcp), cfg, uuid).await?;
                stream.write_all(&frame).await?;
                stream.flush().await?;
                read_xudp_reply(&mut stream).await
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VLESS Vision UDP timeout"))?;
        }
        flow => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported VLESS UDP flow `{flow}` for this transport"),
            ));
        }
    }
    let alpn = transport.alpn(&cfg.alpn)?;
    let tcp = connect_tcp(&cfg.server, cfg.port, dns).await?;
    let mut stream: BoxStream = Box::new(tcp);
    let sni = cfg.sni.as_deref().unwrap_or(&cfg.server);

    if let Some(ropts) = &cfg.reality_opts
        && let Some(pbk) = ropts.public_key.as_deref()
    {
        stream = connect_reality(stream, sni, pbk, ropts.short_id.as_deref(), &alpn, cfg.client_fingerprint.as_deref()).await?;
    } else if cfg.tls.unwrap_or(false) {
        stream = wrap_tls(stream, sni, cfg.skip_cert_verify, &alpn).await?;
    }

    let mut stream = transport.wrap(stream, sni).await?;

    let mut req = Vec::with_capacity(64 + payload.len());
    req.push(0x00);
    req.extend_from_slice(uuid.as_bytes());
    req.push(0x00);
    req.push(0x02); // CMD = UDP
    req.extend_from_slice(&target.port().to_be_bytes());
    match target.ip() {
        Some(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            req.push(0x03);
            req.extend_from_slice(&v6.octets());
        }
        None => {
            let d = target.host_str();
            req.push(0x02);
            req.push(d.len() as u8);
            req.extend_from_slice(d.as_bytes());
        }
    }
    req.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    req.extend_from_slice(payload);
    stream.write_all(&req).await?;
    stream.flush().await?;

    // Strip VLESS response header [ver, addons_len, addons...]
    let mut hdr = [0u8; 2];
    timeout(UDP_PROXY_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VLESS UDP timeout"))??;
    if hdr[1] > 0 {
        let mut addons = vec![0u8; usize::from(hdr[1])];
        stream.read_exact(&mut addons).await?;
    }
    let resp_len = usize::from(stream.read_u16().await?);
    let mut out = vec![0u8; resp_len];
    stream.read_exact(&mut out).await?;
    Ok(out)
}

// Xray's Vision inbound rejects the VLESS UDP command. Carry one datagram
// in an XUDP New frame on a fresh Mux connection (session ID zero).
fn encode_xudp_request(target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "XUDP payload exceeds 65535 bytes",
        )
    })?;
    let mut frame = vec![0, 0, 0, 0, 1, 1, 2]; // length, session, New, Data, UDP
    vless::encode_target(&mut frame, target)?;
    let metadata_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&metadata_len.to_be_bytes());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

async fn read_xudp_reply(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut metadata = [0; 512]; // Xray's Mux metadata limit.
    loop {
        let len = usize::from(stream.read_u16().await?);
        if !(4..=metadata.len()).contains(&len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XUDP metadata length",
            ));
        }
        stream.read_exact(&mut metadata[..len]).await?;
        let [id_hi, id_lo, status, options] = *metadata.first_chunk::<4>().ok_or_else(||io::Error::from(io::ErrorKind::UnexpectedEof))?;
        if [id_hi, id_lo] != [0, 0] || options & !0x03 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XUDP reply metadata",
            ));
        }
        if options & 0x02 != 0 {
            return Err(io::Error::other("XUDP peer reported a session error"));
        }
        match status {
            2 | 4 => {} // Keep or KeepAlive
            3 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "XUDP session ended before a reply",
                ));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid XUDP reply status",
                ));
            }
        }
        // The metadata may include a source address; this API returns only the payload.
        if options & 0x01 != 0 {
            let len = usize::from(stream.read_u16().await?);
            let mut payload = vec![0; len];
            stream.read_exact(&mut payload).await?;
            if status == 2 {
                return Ok(payload);
            }
        }
    }
}

// --- Hysteria2 UDP Datagram ---

pub fn build_hysteria2_udp_datagram(
    session_id: u32,
    pkt_id: u16,
    target: &Target,
    payload: &[u8],
) -> Vec<u8> {
    let authority = target.authority();
    let mut out = Vec::with_capacity(16 + authority.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(0); // frag_id
    out.push(1); // frag_count
    encode_quic_varint(authority.len() as u64, &mut out);
    out.extend_from_slice(authority.as_bytes());
    out.extend_from_slice(payload);
    out
}

async fn exchange_hysteria2_udp(
    cfg: &ProxyConfig,
    password: &str,
    target: &Target,
    payload: &[u8],
    dns: &DnsResolver,
) -> io::Result<Vec<u8>> {
    let alpn = if cfg.alpn.is_empty() {
        vec!["h3".to_owned()]
    } else {
        cfg.alpn.clone()
    };
    let (_ep, conn) = dial_quic(
        &cfg.server,
        cfg.port,
        cfg.sni.as_deref(),
        cfg.skip_cert_verify,
        &alpn,
        dns,
    )
    .await?;

    // Send QUIC Datagram after H3 auth
    let mut ctrl = conn
        .open_uni()
        .await
        .map_err(io::Error::other)?;
    ctrl.write_all(&[0x00, 0x04, 0x00]).await?;
    let (mut auth_s, mut auth_r) = conn
        .open_bi()
        .await
        .map_err(io::Error::other)?;
    let mut qpack = vec![0x00, 0x00, 0xD4, 0xD7, 0x50, 8];
    qpack.extend_from_slice(b"hysteria");
    qpack.extend_from_slice(&[0x51, 5]);
    qpack.extend_from_slice(b"/auth");
    // hysteria-auth literal
    qpack.extend_from_slice(&[0x27, 6]);
    qpack.extend_from_slice(b"hysteria-auth");
    qpack.push(password.len() as u8);
    qpack.extend_from_slice(password.as_bytes());
    let mut frame = Vec::new();
    encode_quic_varint(0x01, &mut frame);
    encode_quic_varint(qpack.len() as u64, &mut frame);
    frame.extend_from_slice(&qpack);
    auth_s.write_all(&frame).await?;
    let _ = auth_s.finish();
    let _ = auth_r.read_to_end(2048).await;

    let dgram = build_hysteria2_udp_datagram(1, 1, target, payload);
    conn.send_datagram(dgram.into())
        .map_err(|e| io::Error::other(format!("Hy2 datagram send: {e}")))?;

    let resp = timeout(UDP_PROXY_TIMEOUT, conn.read_datagram())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hy2 UDP recv timeout"))?
        .map_err(io::Error::other)?;
    if resp.len() < 9 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short Hy2 UDP datagram",
        ));
    }
    let (addr_len, vlen) = decode_quic_varint_slice(&resp[8..])?;
    let start = 8 + vlen + (addr_len as usize);
    if start > resp.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated Hy2 UDP datagram",
        ));
    }
    Ok(resp[start..].to_vec())
}

fn decode_quic_varint_slice(buf: &[u8]) -> io::Result<(u64, usize)> {
    if buf.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty varint"));
    }
    let tag = buf[0] >> 6;
    let len = 1usize << tag;
    if buf.len() < len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated varint",
        ));
    }
    let mut val = u64::from(buf[0] & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

// --- TUIC v5 UDP Datagram ---

async fn exchange_tuic_udp(
    cfg: &ProxyConfig,
    uuid_str: &str,
    password: &str,
    target: &Target,
    payload: &[u8],
    dns: &DnsResolver,
) -> io::Result<Vec<u8>> {
    let uuid = Uuid::parse_str(uuid_str.trim()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TUIC UUID: {e}"),
        )
    })?;
    let alpn = if cfg.alpn.is_empty() {
        vec!["h3".to_owned()]
    } else {
        cfg.alpn.clone()
    };
    let (_ep, conn) = dial_quic(
        &cfg.server,
        cfg.port,
        cfg.sni.as_deref(),
        cfg.skip_cert_verify,
        &alpn,
        dns,
    )
    .await?;

    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .map_err(|_| io::Error::other("TUIC exporter failed"))?;
    let mut auth_s = conn
        .open_uni()
        .await
        .map_err(io::Error::other)?;
    let mut auth = Vec::with_capacity(50);
    auth.extend_from_slice(&[0x05, 0x00]);
    auth.extend_from_slice(uuid.as_bytes());
    auth.extend_from_slice(&token);
    auth_s.write_all(&auth).await?;
    let _ = auth_s.finish();

    let mut dgram = Vec::with_capacity(32 + payload.len());
    dgram.extend_from_slice(&[0x05, 0x02]); // ver 5, Packet cmd
    dgram.extend_from_slice(&1u16.to_be_bytes()); // assoc_id
    dgram.extend_from_slice(&1u16.to_be_bytes()); // pkt_id
    dgram.push(1); // frag_total
    dgram.push(0); // frag_id
    dgram.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    encode_tuic_addr(&mut dgram, target)?;
    dgram.extend_from_slice(payload);

    conn.send_datagram(dgram.into())
        .map_err(|e| io::Error::other(format!("TUIC datagram send: {e}")))?;

    let resp = timeout(UDP_PROXY_TIMEOUT, conn.read_datagram())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TUIC UDP recv timeout"))?
        .map_err(io::Error::other)?;
    if resp.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short TUIC UDP datagram",
        ));
    }
    let size = usize::from(u16::from_be_bytes([resp[8], resp[9]]));
    if resp.len() < size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TUIC UDP payload",
        ));
    }
    Ok(resp[resp.len() - size..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vision_proxy(port: u16, public_key: &str) -> ProxyConfig {
        serde_yaml::from_str(&format!(
            "name: vision\ntype: vless\nserver: 127.0.0.1\nport: {port}\n\
             uuid: 00000000-0000-4000-8000-000000000001\nflow: xtls-rprx-vision\n\
             network: tcp\nsni: localhost\nreality-opts:\n  public-key: {public_key}\n\
             \x20 short-id: abcd\n"
        ))
        .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires a local Xray Vision REALITY inbound and UDP echo server"]
    async fn vision_udp_xray_loopback() {
        let proxy_port = std::env::var("XRAY_PORT").unwrap().parse().unwrap();
        let echo_port = std::env::var("ECHO_PORT").unwrap().parse().unwrap();
        let cfg = vision_proxy(proxy_port, &std::env::var("XRAY_PUBLIC_KEY").unwrap());
        let dns = DnsResolver::new(&crate::config::DnsConfig::default());
        for (host, size) in [("127.0.0.1", 64), ("localhost", 4500)] {
            let target = Target::new(host, echo_port).unwrap();
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let reply = exchange_udp_via_proxy(&cfg, &target, &payload, &dns)
                .await
                .unwrap();
            assert_eq!(reply, payload);
        }
    }

    #[test]
    fn shadowsocks_aead_udp_roundtrip() {
        let target = Target::new("8.8.8.8", 53).unwrap();
        let payload = b"dns-udp-query-over-ss";
        for cipher in [
            SsCipher::Aes128Gcm,
            SsCipher::Aes256Gcm,
            SsCipher::ChaCha20Poly1305,
        ] {
            let sealed = seal_ss_udp_packet(cipher, "ss-udp-secret", &target, payload).unwrap();
            let opened = open_ss_udp_packet(cipher, "ss-udp-secret", &sealed).unwrap();
            assert_eq!(opened, payload);
        }
    }

    #[test]
    fn hysteria2_udp_datagram_format() {
        let target = Target::new("1.1.1.1", 53).unwrap();
        let pkt = build_hysteria2_udp_datagram(7, 42, &target, b"hello-udp");
        assert_eq!(&pkt[..4], &7u32.to_be_bytes());
        assert_eq!(&pkt[4..6], &42u16.to_be_bytes());
        assert_eq!(pkt[6], 0);
        assert_eq!(pkt[7], 1);
        assert!(pkt.ends_with(b"hello-udp"));
    }
}
