use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use crate::config::TunConfig;
use crate::route::{Router, Target};

/// Minimal parsed IPv4 packet view for TUN inspection and routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4HeaderInfo {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    pub header_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
}

pub fn parse_ipv4_packet(pkt: &[u8]) -> Option<Ipv4HeaderInfo> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < ihl + 4 {
        return None;
    }
    let protocol = pkt[9];
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some(Ipv4HeaderInfo {
        src,
        dst,
        protocol,
        header_len: ihl,
        src_port,
        dst_port,
    })
}

pub fn build_ipv4_udp_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + udp_len as usize) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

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
pub async fn start_tun(cfg: TunConfig, router: Arc<Router>) -> io::Result<()> {
    use std::path::PathBuf;
    use std::process::Command;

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
        wintun::load_from_path(&dll_path)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("failed to load wintun.dll: {e}")))?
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
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("wintun start_session: {e}")))?,
    );
    println!("TUN {dev_name} 198.18.0.1/16");

    let recv_session = Arc::clone(&session);
    tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Handle::current();
        loop {
            match recv_session.receive_blocking() {
                Ok(packet) => {
                    let bytes = packet.bytes();
                    if let Some(info) = parse_ipv4_packet(bytes) {
                        // Handle UDP packets (e.g., DNS / QUIC) through Router + UDP-over-Proxy
                        if info.protocol == 17 && bytes.len() > info.header_len + 8 {
                            let payload = bytes[info.header_len + 8..].to_vec();
                            let router_c = Arc::clone(&router);
                            let send_s = Arc::clone(&recv_session);
                            rt.spawn(async move {
                                let Ok(target) = Target::new(&info.dst.to_string(), info.dst_port) else {
                                    return;
                                };
                                let (outbound, effective, _) = router_c.decide(&target).await;
                                if router_c.outbounds().is_reject(&outbound) {
                                    return;
                                }
                                let reply_opt = match router_c
                                    .outbounds()
                                    .exchange_udp(&outbound, &effective, &payload)
                                    .await
                                {
                                    Ok(Some(r)) => Some(r),
                                    Ok(None) => direct_udp_exchange(&effective, &payload, router_c.outbounds().dns()).await.ok(),
                                    Err(_) => None,
                                };
                                if let Some(reply) = reply_opt {
                                    let raw = build_ipv4_udp_packet(
                                        info.dst,
                                        info.dst_port,
                                        info.src,
                                        info.src_port,
                                        &reply,
                                    );
                                    if let Ok(mut out_pkt) = send_s.allocate_send_packet(raw.len() as u16) {
                                        out_pkt.bytes_mut().copy_from_slice(&raw);
                                        send_s.send_packet(out_pkt);
                                    }
                                }
                            });
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Keep adapter alive until shutdown
    std::future::pending::<()>().await;
    drop(adapter);
    Ok(())
}

#[cfg(not(windows))]
pub async fn start_tun(_cfg: TunConfig, _router: Arc<Router>) -> io::Result<()> {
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
    let bind = if dest.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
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
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 2),
            53000,
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            b"query",
        );
        let info = parse_ipv4_packet(&pkt).unwrap();
        assert_eq!(info.src, Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(info.dst, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(info.protocol, 17);
        assert_eq!(info.src_port, 53000);
        assert_eq!(info.dst_port, 53);
        assert_eq!(&pkt[info.header_len + 8..], b"query");
    }
}
