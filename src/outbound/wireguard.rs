use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use blake2::digest::consts::U16;
use blake2::{Blake2s, Blake2s256, Digest};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::dns::DnsResolver;
use crate::outbound::tls::BoxStream;
use crate::route::Target;

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const TAI64N_EPOCH_OFFSET: u64 = 0x4000_0000_0000_000a;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);

type Blake2s128 = Blake2s<U16>;

fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn blake2s_keyed_16(key: &[u8], data: &[u8]) -> [u8; 16] {
    use blake2::digest::Mac;
    type Blake2sMac16 = blake2::Blake2sMac<U16>;
    let mut mac = <Blake2sMac16 as Mac>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = blake2s_256(&[key]);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let inner = blake2s_256(&[&ipad, data]);
    blake2s_256(&[&opad, &inner])
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let prk = hmac_blake2s(key, input);
    hmac_blake2s(&prk, &[0x01])
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut t2_in = [0u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &t2_in);
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut t2_in = [0u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &t2_in);
    let mut t3_in = [0u8; 33];
    t3_in[..32].copy_from_slice(&t2);
    t3_in[32] = 0x03;
    let t3 = hmac_blake2s(&prk, &t3_in);
    (t1, t2, t3)
}

fn aead_seal(key: &[u8; 32], counter: u64, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let mut buf = plain.to_vec();
    ChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .encrypt_in_place((&nonce).into(), aad, &mut buf)
        .unwrap();
    buf
}

fn aead_open(key: &[u8; 32], counter: u64, aad: &[u8], cipher: &[u8]) -> io::Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let mut buf = cipher.to_vec();
    ChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .decrypt_in_place((&nonce).into(), aad, &mut buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WireGuard AEAD decrypt failed"))?;
    Ok(buf)
}

fn tai64n_now() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs().wrapping_add(TAI64N_EPOCH_OFFSET);
    let nanos = dur.subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

fn decode_wg_key(raw: &str) -> io::Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(raw.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid WireGuard key: {e}")))?;
    if bytes.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WireGuard key must be 32 bytes",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub struct WgHandshakeState {
    chain_key: [u8; 32],
    hash: [u8; 32],
    local_static: StaticSecret,
    local_eph: StaticSecret,
    peer_pub: PublicKey,
    psk: [u8; 32],
    sender_index: u32,
    reserved: [u8; 3],
}

pub struct WgTransportSession {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    peer_index: u32,
    send_counter: u64,
    reserved: [u8; 3],
}

impl WgHandshakeState {
    pub fn new(
        private_key: [u8; 32],
        peer_public_key: [u8; 32],
        psk: Option<[u8; 32]>,
        reserved: [u8; 3],
    ) -> Self {
        let mut eph_raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut eph_raw);
        let sender_index: u32 = rand::random();
        Self {
            chain_key: [0u8; 32],
            hash: [0u8; 32],
            local_static: StaticSecret::from(private_key),
            local_eph: StaticSecret::from(eph_raw),
            peer_pub: PublicKey::from(peer_public_key),
            psk: psk.unwrap_or([0u8; 32]),
            sender_index,
            reserved,
        }
    }

    pub fn build_initiation(&mut self) -> Vec<u8> {
        let c0 = blake2s_256(&[WG_CONSTRUCTION]);
        let h0 = blake2s_256(&[&c0, WG_IDENTIFIER]);
        let h1 = blake2s_256(&[&h0, self.peer_pub.as_bytes()]);

        let eph_pub = PublicKey::from(&self.local_eph);
        let c1 = kdf1(&c0, eph_pub.as_bytes());
        let h2 = blake2s_256(&[&h1, eph_pub.as_bytes()]);

        let dh_es = self.local_eph.diffie_hellman(&self.peer_pub);
        let (c2, k1) = kdf2(&c1, dh_es.as_bytes());
        let local_pub = PublicKey::from(&self.local_static);
        let enc_static = aead_seal(&k1, 0, &h2, local_pub.as_bytes());
        let h3 = blake2s_256(&[&h2, &enc_static]);

        let dh_ss = self.local_static.diffie_hellman(&self.peer_pub);
        let (c3, k2) = kdf2(&c2, dh_ss.as_bytes());
        let ts = tai64n_now();
        let enc_ts = aead_seal(&k2, 0, &h3, &ts);
        let h4 = blake2s_256(&[&h3, &enc_ts]);

        self.chain_key = c3;
        self.hash = h4;

        let mut msg = Vec::with_capacity(148);
        msg.push(1); // Type 1: Handshake Initiation
        msg.extend_from_slice(&self.reserved);
        msg.extend_from_slice(&self.sender_index.to_le_bytes());
        msg.extend_from_slice(eph_pub.as_bytes());
        msg.extend_from_slice(&enc_static);
        msg.extend_from_slice(&enc_ts);

        let mac1_key = blake2s_256(&[WG_LABEL_MAC1, self.peer_pub.as_bytes()]);
        let mac1 = blake2s_keyed_16(&mac1_key, &msg);
        msg.extend_from_slice(&mac1);
        msg.extend_from_slice(&[0u8; 16]); // mac2 = zeros
        let _ = Blake2s128::new();
        msg
    }

    pub fn consume_response(&self, resp: &[u8]) -> io::Result<WgTransportSession> {
        if resp.len() < 92 || resp[0] != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WireGuard Handshake Response",
            ));
        }
        let peer_index = u32::from_le_bytes(resp[4..8].try_into().unwrap());
        let receiver_index = u32::from_le_bytes(resp[8..12].try_into().unwrap());
        if receiver_index != self.sender_index {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WireGuard receiver index mismatch",
            ));
        }
        let mut peer_eph_bytes = [0u8; 32];
        peer_eph_bytes.copy_from_slice(&resp[12..44]);
        let peer_eph = PublicKey::from(peer_eph_bytes);
        let enc_nothing = &resp[44..60];

        let c4 = kdf1(&self.chain_key, peer_eph.as_bytes());
        let h5 = blake2s_256(&[&self.hash, peer_eph.as_bytes()]);

        let dh_ee = self.local_eph.diffie_hellman(&peer_eph);
        let c5 = kdf1(&c4, dh_ee.as_bytes());

        let dh_se = self.local_static.diffie_hellman(&peer_eph);
        let c6 = kdf1(&c5, dh_se.as_bytes());

        let (c7, tau, k3) = kdf3(&c6, &self.psk);
        let h6 = blake2s_256(&[&h5, &tau]);

        let nothing = aead_open(&k3, 0, &h6, enc_nothing)?;
        if !nothing.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WireGuard response payload not empty",
            ));
        }

        let (send_key, recv_key) = kdf2(&c7, b"");
        Ok(WgTransportSession {
            send_key,
            recv_key,
            peer_index,
            send_counter: 0,
            reserved: self.reserved,
        })
    }
}

impl WgTransportSession {
    pub fn seal_ip_packet(&mut self, ip_packet: &[u8]) -> Vec<u8> {
        // WireGuard pads IP packets to 16-byte multiples
        let padded_len = (ip_packet.len() + 15) & !15;
        let mut padded = vec![0u8; padded_len];
        padded[..ip_packet.len()].copy_from_slice(ip_packet);

        let counter = self.send_counter;
        self.send_counter = self.send_counter.wrapping_add(1);
        let ciphertext = aead_seal(&self.send_key, counter, b"", &padded);

        let mut pkt = Vec::with_capacity(16 + ciphertext.len());
        pkt.push(4); // Type 4: Transport Data
        pkt.extend_from_slice(&self.reserved);
        pkt.extend_from_slice(&self.peer_index.to_le_bytes());
        pkt.extend_from_slice(&counter.to_le_bytes());
        pkt.extend_from_slice(&ciphertext);
        pkt
    }

    pub fn open_ip_packet(&self, pkt: &[u8]) -> io::Result<Vec<u8>> {
        if pkt.len() < 32 || pkt[0] != 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WireGuard transport packet",
            ));
        }
        let counter = u64::from_le_bytes(pkt[8..16].try_into().unwrap());
        aead_open(&self.recv_key, counter, b"", &pkt[16..])
    }
}

// --- Pure-Rust Userspace IP/TCP Device via smoltcp ---

struct WgMemoryDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl WgMemoryDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }
}

struct WgRxToken(Vec<u8>);
impl RxToken for WgRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct WgTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for WgTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for WgMemoryDevice {
    type RxToken<'a> = WgRxToken where Self: 'a;
    type TxToken<'a> = WgTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((WgRxToken(pkt), WgTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(WgTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub async fn connect_wireguard(
    server: &str,
    port: u16,
    private_key_b64: &str,
    peer_public_key_b64: &str,
    psk_b64: Option<&str>,
    local_ip_str: Option<&str>,
    mtu: Option<u16>,
    reserved_opt: Option<&[u8]>,
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let private_key = decode_wg_key(private_key_b64)?;
    let peer_pub = decode_wg_key(peer_public_key_b64)?;
    let psk = match psk_b64.filter(|s| !s.trim().is_empty()) {
        Some(raw) => Some(decode_wg_key(raw)?),
        None => None,
    };
    let mut reserved = [0u8; 3];
    if let Some(r) = reserved_opt {
        for (i, &b) in r.iter().take(3).enumerate() {
            reserved[i] = b;
        }
    }

    let endpoint_addrs = dns.resolve(server, port).await?;
    let peer_endpoint = *endpoint_addrs.first().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "no resolved WireGuard endpoint")
    })?;

    let target_addrs = match target.ip() {
        Some(ip) => vec![SocketAddr::new(ip, target.port())],
        None => dns.resolve(&target.dns_name(), target.port()).await?,
    };
    let dest_v4 = target_addrs
        .iter()
        .find_map(|a| match a.ip() {
            IpAddr::V4(v4) => Some((v4, a.port())),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard userspace TCP requires an IPv4 destination address",
            )
        })?;

    let local_v4: Ipv4Addr = local_ip_str
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(Ipv4Addr::new(10, 0, 0, 2));

    let bind_addr = if peer_endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let udp = UdpSocket::bind(bind_addr).await?;
    udp.connect(peer_endpoint).await?;

    // Perform WireGuard Noise_IKpsk2 handshake
    let mut hs = WgHandshakeState::new(private_key, peer_pub, psk, reserved);
    let init_pkt = hs.build_initiation();
    udp.send(&init_pkt).await?;

    let mut resp_buf = [0u8; 256];
    let n = timeout(HANDSHAKE_TIMEOUT, udp.recv(&mut resp_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WireGuard handshake timeout"))??;
    let mut session = hs.consume_response(&resp_buf[..n])?;

    // Spin up userspace smoltcp TCP connection over the WireGuard tunnel
    let (client_side, mut bridge_side) = duplex(65536);
    let mtu_val = usize::from(mtu.unwrap_or(1280).clamp(576, 1500));

    tokio::spawn(async move {
        let mut device = WgMemoryDevice::new(mtu_val);
        let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local_v4), 32));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(0, 0, 0, 1));

        let rx_buf = TcpSocketBuffer::new(vec![0u8; 65536]);
        let tx_buf = TcpSocketBuffer::new(vec![0u8; 65536]);
        let mut tcp_socket = TcpSocket::new(rx_buf, tx_buf);
        let local_port = 40000 + (rand::random::<u16>() % 20000);
        let remote_ep = IpEndpoint::new(IpAddress::Ipv4(dest_v4.0), dest_v4.1);
        if tcp_socket.connect(iface.context(), remote_ep, local_port).is_err() {
            return;
        }

        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(tcp_socket);

        let mut udp_buf = vec![0u8; 4096];
        let mut app_buf = vec![0u8; 16384];
        let mut tick = tokio::time::interval(Duration::from_millis(10));

        loop {
            iface.poll(SmolInstant::now(), &mut device, &mut sockets);

            // Flush encrypted IP packets to UDP peer
            while let Some(ip_pkt) = device.tx_queue.pop_front() {
                let wg_pkt = session.seal_ip_packet(&ip_pkt);
                if udp.send(&wg_pkt).await.is_err() {
                    return;
                }
            }

            // Deliver received TCP data to bridge_side
            {
                let sock = sockets.get_mut::<TcpSocket>(handle);
                if sock.can_recv() {
                    if let Ok(data) = sock.recv(|buf| (buf.len(), buf.to_vec()))
                        && !data.is_empty()
                        && bridge_side.write_all(&data).await.is_err()
                    {
                        return;
                    }
                }
                if !sock.is_open() {
                    return;
                }
            }

            tokio::select! {
                res = udp.recv(&mut udp_buf) => {
                    match res {
                        Ok(n) if n >= 32 => {
                            if let Ok(ip_pkt) = session.open_ip_packet(&udp_buf[..n]) {
                                device.rx_queue.push_back(ip_pkt);
                            }
                        }
                        Ok(_) => {}
                        Err(_) => return,
                    }
                }
                res = bridge_side.read(&mut app_buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            sockets.get_mut::<TcpSocket>(handle).close();
                            return;
                        }
                        Ok(n) => {
                            let sock = sockets.get_mut::<TcpSocket>(handle);
                            if sock.can_send() {
                                let _ = sock.send_slice(&app_buf[..n]);
                            }
                        }
                    }
                }
                _ = tick.tick() => {}
            }
        }
    });

    Ok(Box::new(client_side))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_initiation_and_transport_roundtrip() {
        let mut hs = WgHandshakeState::new([1u8; 32], [2u8; 32], None, [0, 0, 0]);
        let init = hs.build_initiation();
        assert_eq!(init.len(), 148);
        assert_eq!(init[0], 1);

        let key = [0x55u8; 32];
        let mut sender = WgTransportSession {
            send_key: key,
            recv_key: key,
            peer_index: 42,
            send_counter: 0,
            reserved: [0, 0, 0],
        };
        let sealed = sender.seal_ip_packet(b"fake-ip-packet-payload");
        assert_eq!(sealed[0], 4);
        let opened = sender.open_ip_packet(&sealed).unwrap();
        assert!(opened.starts_with(b"fake-ip-packet-payload"));
    }
}
