use std::io;
#[cfg(any(windows, test))]
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, RwLock};

#[cfg(any(windows, test))]
mod tcp;
#[cfg(any(windows, test))]
mod sniff;

use crate::config::TunConfig;
use crate::route::Router;

#[cfg(windows)]
use crate::route::Target;

#[cfg(any(windows, test))]
struct Ipv4UdpDatagram {
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: std::ops::Range<usize>,
}

#[cfg(any(windows, test))]
fn parse_ipv4_udp_datagram(packet: &[u8]) -> Option<Ipv4UdpDatagram> {
    use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};

    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.version() != 4
        || ip.header_len() < 20
        || ip.next_header() != IpProtocol::Udp
        || ip.more_frags()
        || ip.frag_offset() != 0
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    if udp.dst_port() == 0 {
        return None;
    }
    let payload_offset = usize::from(ip.header_len()) + 8;
    Some(Ipv4UdpDatagram {
        source: SocketAddrV4::new(ip.src_addr(), udp.src_port()),
        destination: SocketAddrV4::new(ip.dst_addr(), udp.dst_port()),
        payload: payload_offset..payload_offset + udp.payload().len(),
    })
}

#[cfg(any(windows, test))]
fn build_ipv4_udp_packet(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let total_len = u16::try_from(payload.len().checked_add(28)?).ok()?;
    let udp_len = total_len - 20;
    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&source.ip().octets());
    pkt[16..20].copy_from_slice(&destination.ip().octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&source.port().to_be_bytes());
    pkt[22..24].copy_from_slice(&destination.port().to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    Some(pkt)
}

#[cfg(any(windows, test))]
fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(windows)]
pub async fn start_tun(cfg: TunConfig, router: Arc<RwLock<Arc<Router>>>) -> io::Result<()> {
    use std::future::{Future, poll_fn};
    use std::path::PathBuf;
    use std::process::Command;
    use std::task::Poll;
    use std::time::Duration;
    use tokio::io::{AsyncWriteExt, copy_bidirectional};
    use tokio::sync::{Semaphore, mpsc};
    use tokio::time::{Instant, sleep, timeout};

    let dll_candidates = [
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("wintun.dll"))),
        Some(PathBuf::from("wintun.dll")),
    ];
    let dll_path = dll_candidates
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "wintun.dll not found next to avenroute.exe; place wintun.dll (amd64) beside the binary and run as Administrator to enable TUN mode",
            )
        })?;

    let wintun = unsafe {
        wintun::load_from_path(&dll_path).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("failed to load wintun.dll: {e}"),
            )
        })?
    };
    let dev_name = cfg.device.as_deref().unwrap_or("AvenRoute");
    let adapter = wintun::Adapter::create(&wintun, dev_name, "AvenRoute TUN", None)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("failed to create Wintun adapter `{dev_name}` (requires Administrator privileges): {e}"),
            )
        })?;

    // Configure virtual interface IP (198.18.0.1/16) and verify exit status
    let ip_status = Command::new("netsh")
        .args([
            "interface",
            "ip",
            "set",
            "address",
            &format!("name={dev_name}"),
            "static",
            "198.18.0.1",
            "255.255.0.0",
        ])
        .status()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("failed to run netsh to configure TUN IP: {e}"),
            )
        })?;
    if !ip_status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("netsh failed to assign IP to Wintun adapter `{dev_name}` (exit {ip_status})"),
        ));
    }

    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("wintun start_session: {e}"))
            })?,
    );
    let _session_guard = SessionGuard(Arc::clone(&session));
    let mut tcp = tcp::TcpLayer::new(
        Ipv4Addr::new(198, 18, 0, 1),
        usize::from(cfg.mtu.unwrap_or(1500).clamp(576, 1500)),
    );
    println!("TUN {dev_name} 198.18.0.1/16");

    let (packet_tx, mut packet_rx) = mpsc::channel(256);
    let recv_session = Arc::clone(&session);
    let receive = tokio::task::spawn_blocking(move || -> io::Result<()> {
        while !packet_tx.is_closed() {
            let packet = recv_session.receive_blocking().map_err(io::Error::other)?;
            match packet_tx.try_reserve() {
                Ok(permit) => permit.send(packet.bytes().to_vec()),
                Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
        Ok(())
    });

    let udp_slots = Arc::new(Semaphore::new(64));
    let mut timer = Box::pin(sleep(Duration::ZERO));
    while let Some(packet) = tokio::select! {
        packet = packet_rx.recv() => packet,
        packet = poll_fn(|cx| {
            tcp.drive(cx, |dest, mut client| {
                let router = router.read().unwrap().clone();
                tokio::spawn(async move {
                    let Ok(target) = Target::new(&dest.ip().to_string(), dest.port()) else {
                        return;
                    };
                    let (host, prefix) = if cfg.sniff_tcp
                        && router.outbounds().dns().lookup_fake_ip((*dest.ip()).into()).is_none()
                    {
                        match sniff::read_prefix(&mut client).await {
                            Ok(result) => result,
                            Err(_) => return,
                        }
                    } else {
                        (None, Vec::new())
                    };
                    let sniffed = host.as_deref().and_then(|name| Target::new(name, dest.port()).ok());
                    let (outbound, effective, _) = router.decide_with_domain(&target, sniffed.as_ref()).await;
                    let Ok(Ok(mut upstream)) = timeout(
                        Duration::from_secs(15),
                        router.outbounds().connect(&outbound, &effective),
                    ).await else {
                        return;
                    };
                    if !prefix.is_empty()
                        && !matches!(timeout(Duration::from_secs(15), upstream.write_all(&prefix)).await, Ok(Ok(())))
                    {
                        return;
                    }
                    let _ = copy_bidirectional(&mut client, &mut upstream).await;
                }).abort_handle()
            }, |raw| send_packet(&session, &raw));
            if let Some(delay) = tcp.poll_delay() {
                timer.as_mut().reset(Instant::now() + delay);
                if timer.as_mut().poll(cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
            }
            Poll::Pending::<Option<Vec<u8>>>
        }) => packet,
    } {
        // The TCP path validates the entire packet before giving it to smoltcp.
        if packet.first().is_some_and(|byte| byte >> 4 == 4) && packet.get(9) == Some(&6) {
            tcp.ingest(packet);
            continue;
        }
        let Some(datagram) = parse_ipv4_udp_datagram(&packet) else {
            continue;
        };
        let Ok(permit) = Arc::clone(&udp_slots).try_acquire_owned() else {
            continue;
        };
        let router = router.read().unwrap().clone();
        let session = Arc::clone(&session);
        let Ipv4UdpDatagram {
            source,
            destination,
            payload,
        } = datagram;
        tokio::spawn(async move {
            let _permit = permit;
            let payload = &packet[payload];
            let Ok(target) = Target::new(&destination.ip().to_string(), destination.port()) else {
                return;
            };
            let (outbound, effective, _) = router.decide(&target).await;
            let reply = match router
                .outbounds()
                .exchange_udp(&outbound, &effective, payload)
                .await
            {
                Ok(Some(reply)) => reply,
                Ok(None) => {
                    let Ok(reply) =
                        direct_udp_exchange(&effective, payload, router.outbounds().dns()).await
                    else {
                        return;
                    };
                    reply
                }
                Err(_) => return,
            };
            if let Some(raw) = build_ipv4_udp_packet(destination, source, &reply) {
                send_packet(&session, &raw);
            }
        });
    }
    receive.await?
}

#[cfg(windows)]
struct SessionGuard(Arc<wintun::Session>);

#[cfg(windows)]
impl Drop for SessionGuard {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}

#[cfg(windows)]
fn send_packet(session: &Arc<wintun::Session>, raw: &[u8]) {
    if let Ok(mut packet) = session.allocate_send_packet(raw.len() as u16) {
        packet.bytes_mut().copy_from_slice(raw);
        session.send_packet(packet);
    }
}

#[cfg(not(windows))]
pub async fn start_tun(_cfg: TunConfig, _router: Arc<RwLock<Arc<Router>>>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Wintun TUN mode is currently implemented for Windows x64",
    ))
}

#[cfg(windows)]
async fn direct_udp_exchange(
    target: &Target,
    payload: &[u8],
    dns: &crate::dns::DnsResolver,
) -> io::Result<Vec<u8>> {
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    let addrs = match target.ip() {
        Some(ip) => vec![SocketAddr::new(ip, target.port())],
        None => dns.resolve(&target.dns_name(), target.port()).await?,
    };
    let dest = *addrs
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no UDP dest"))?;
    let bind = if dest.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(dest).await?;
    sock.send(payload).await?;
    let mut buf = vec![0u8; 4096];
    let n = timeout(Duration::from_secs(4), sock.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TUN direct UDP timeout"))??;
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_ipv4_udp_packet() {
        let source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 53000);
        let destination = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53);
        let mut packet = build_ipv4_udp_packet(source, destination, b"query").unwrap();

        // Extra bytes beyond the IPv4 packet must not be relayed.
        packet.extend_from_slice(b"trailing bytes");
        let parsed = parse_ipv4_udp_datagram(&packet).unwrap();
        assert_eq!(parsed.source, source);
        assert_eq!(parsed.destination, destination);
        assert_eq!(&packet[parsed.payload], b"query");
        assert!(parse_ipv4_udp_datagram(&packet[..32]).is_none());

        let mut invalid_header = packet.clone();
        invalid_header[0] = 0x44;
        assert!(parse_ipv4_udp_datagram(&invalid_header).is_none());
        let mut fragment = packet.clone();
        fragment[6] = 0x20; // More fragments
        assert!(parse_ipv4_udp_datagram(&fragment).is_none());
        packet[24..26].copy_from_slice(&200u16.to_be_bytes());
        assert!(parse_ipv4_udp_datagram(&packet).is_none());
        assert!(build_ipv4_udp_packet(source, destination, &[0; 65_508]).is_none());
    }
}
