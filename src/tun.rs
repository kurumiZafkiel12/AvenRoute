use std::io;
#[cfg(windows)]
mod journal;

#[cfg(windows)]
pub(crate) fn recover_windows(force: bool) -> io::Result<usize> {
    let journal=journal::Journal::acquire()?;
    if !journal.pending(force)? {return Ok(0)}
    let path = std::env::current_exe()?.with_file_name("wintun.dll");
    let driver = unsafe { wintun::load_from_path(path) }.map_err(io::Error::other)?;
    journal.recover(&driver)
}

#[cfg(any(windows, target_os = "linux", test))]
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::start_tun;

#[cfg(any(windows, target_os = "linux", test))]
mod packet;
#[cfg(any(windows, target_os = "linux", test))]
mod sniff;
#[cfg(any(windows, target_os = "linux", test))]
mod tcp;
#[cfg(any(windows, target_os = "linux", test))]
mod udp_flow;

use crate::config::TunConfig;
use crate::route::Router;

#[cfg(any(windows, target_os = "linux", test))]
use crate::outbound::OutboundManager;
#[cfg(any(windows, target_os = "linux", test))]
use crate::route::Target;

#[cfg(any(windows, test))]
const TUN_IPV6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfd00, 0xa7e0, 0x726f, 0, 0, 0, 0, 1);

#[cfg(any(windows, target_os = "linux", test))]
fn hijack_dns(rules: &[String], tcp: bool, dest: SocketAddr) -> bool {
    rules.iter().any(|rule| {
        let address = match rule.trim().split_once("://") {
            Some(("tcp", addr)) if tcp => addr,
            Some(("udp", addr)) if !tcp => addr,
            None if !tcp => rule.trim(),
            _ => return false,
        };
        if let Some(port) = address.strip_prefix("any:") {
            return port.parse::<u16>().ok() == Some(dest.port());
        }
        address.parse::<SocketAddr>().ok() == Some(dest)
    })
}

#[cfg(any(windows, target_os = "linux", test))]
struct UdpDatagram {
    source: SocketAddr,
    destination: SocketAddr,
    payload: std::ops::Range<usize>,
}

#[cfg(any(windows, target_os = "linux", test))]
fn parse_udp_datagram(packet: &[u8]) -> Option<UdpDatagram> {
    use smoltcp::wire::{IpProtocol, UdpPacket};
    if packet.first()? >> 4 == 4 {
        return parse_ipv4_udp_datagram(packet);
    }
    let ip = packet::IpPacket::parse(packet)?;
    if ip.protocol != IpProtocol::Udp {
        return None;
    }
    let udp = UdpPacket::new_checked(&packet[ip.payload.clone()]).ok()?;
    if udp.dst_port() == 0
        || udp.checksum() == 0
        || !udp.verify_checksum(&ip.source.into(), &ip.destination.into())
    {
        return None;
    }
    let start = ip.payload.start + 8;
    Some(UdpDatagram {
        source: SocketAddr::new(ip.source, udp.src_port()),
        destination: SocketAddr::new(ip.destination, udp.dst_port()),
        payload: start..start + udp.payload().len(),
    })
}

#[cfg(any(windows, target_os = "linux", test))]
fn build_udp_packet(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (source, destination) {
        (SocketAddr::V4(source), SocketAddr::V4(destination)) => {
            build_ipv4_udp_packet(source, destination, payload)
        }
        (SocketAddr::V6(source), SocketAddr::V6(destination)) => {
            use smoltcp::wire::{IpAddress, UdpPacket};
            let packet_len = u16::try_from(payload.len().checked_add(48)?).ok()?;
            let udp_len = packet_len - 40;
            let mut packet = vec![0; usize::from(packet_len)];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&udp_len.to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.ip().octets());
            packet[24..40].copy_from_slice(&destination.ip().octets());
            let mut udp = UdpPacket::new_unchecked(&mut packet[40..]);
            udp.set_src_port(source.port());
            udp.set_dst_port(destination.port());
            udp.set_len(udp_len);
            udp.payload_mut().copy_from_slice(payload);
            udp.fill_checksum(
                &IpAddress::Ipv6(*source.ip()),
                &IpAddress::Ipv6(*destination.ip()),
            );
            Some(packet)
        }
        _ => None,
    }
}

#[cfg(any(windows, target_os = "linux", test))]
fn parse_ipv4_udp_datagram(packet: &[u8]) -> Option<UdpDatagram> {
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
    Some(UdpDatagram {
        source: SocketAddr::new(ip.src_addr().into(), udp.src_port()),
        destination: SocketAddr::new(ip.dst_addr().into(), udp.dst_port()),
        payload: payload_offset..payload_offset + udp.payload().len(),
    })
}

#[cfg(any(windows, target_os = "linux", test))]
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

#[cfg(any(windows, target_os = "linux", test))]
fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(windows)]
pub(crate) struct WindowsTun {
    routes: WindowsRoutes,
    session: Arc<wintun::Session>,
    name: String,
    mtu: usize,
}

#[cfg(windows)]
impl WindowsTun {
    pub(crate) fn open(cfg: &TunConfig) -> io::Result<Self> {
        let name = cfg.device.as_deref().unwrap_or("AvenRoute");
        if name.trim().is_empty() || name.chars().any(char::is_control) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Windows TUN device name",
            ));
        }
        let prefixes = windows_route_prefixes(cfg)?;
        let mtu = usize::from(cfg.mtu.unwrap_or(1500).clamp(1280, 1500));
        let path = std::env::current_exe()?.with_file_name("wintun.dll");
        if !path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "wintun.dll not found next to AvenRoute.exe; place the official amd64 DLL beside the executable",
            ));
        }
        // SAFETY: load the driver from the executable's directory explicitly.
        let wintun = unsafe { wintun::load_from_path(&path) }
            .map_err(|e| io::Error::other(format!("failed to load wintun.dll: {e}")))?;
        let journal = journal::Journal::acquire()?;
        if journal.pending(false)? {
            println!("TUN-RECOVERED {}",journal.recover(&wintun)?);
        }
        let adapter =
            wintun::Adapter::create(&wintun, name, "AvenRoute TUN", None).map_err(|e| {
                io::Error::other(format!(
                    "failed to create Wintun adapter {name:?} (run as Administrator): {e}"
                ))
            })?;
        // The interface index targets our adapter even if Windows adjusts its name.
        let index = adapter.get_adapter_index().map_err(io::Error::other)?;
        let ipv4_name = format!("name={index}");
        let interface = format!("interface={index}");
        let ipv6_address = format!("address={TUN_IPV6}");
        let interface_mtu = format!("mtu={mtu}");
        configure_wintun(
            "IPv4 address",
            [
                "ipv4",
                "set",
                "address",
                &ipv4_name,
                "source=static",
                "address=198.18.0.1",
                "mask=255.255.0.0",
                "gateway=none",
                "store=active",
            ],
        )?;
        configure_wintun(
            "IPv6 address",
            [
                "ipv6",
                "add",
                "address",
                &interface,
                &ipv6_address,
                "store=active",
            ],
        )?;
        for family in ["ipv4", "ipv6"] {
            configure_wintun(
                family,
                [
                    family,
                    "set",
                    "subinterface",
                    &interface,
                    &interface_mtu,
                    "store=active",
                ],
            )?;
        }
        let session = adapter
            .start_session(4 * 1024 * 1024)
            .map_err(|e| io::Error::other(format!("failed to start Wintun session: {e}")))?;
        let name = adapter.get_name().map_err(io::Error::other)?;
        let mut routes = WindowsRoutes {
            journal, name: name.clone(), guid: adapter.get_guid(), index,
            installed: Vec::new(),
        };
        for prefix in prefixes {
            let mut planned = routes.installed.clone();
            planned.push(prefix);
            routes.journal.sync(index, &name, routes.guid, &planned)?;
            if let Err(error) = WindowsRoutes::update(index, "add", prefix) {
                routes.journal.sync(index, &name, routes.guid, &routes.installed)?;
                return Err(error);
            }
            routes.installed = planned;
        }
        Ok(Self {
            routes,
            session: Arc::new(session),
            name,
            mtu,
        })
    }

    pub(crate) async fn serve(
        self,
        cfg: TunConfig,
        router: Arc<RwLock<Arc<Router>>>,
    ) -> io::Result<()> {
        use tokio::sync::mpsc;
        let Self {
            session,
            name,
            mtu,
            routes,
        } = self;
        let _session_guard = SessionGuard(Arc::clone(&session));
        // Keep routes installed for exactly the lifetime of this data plane.
        let routes = routes;
        println!("TUN-ROUTES {}", routes.installed.len());
        let tcp = tcp::TcpLayer::new(Ipv4Addr::new(198, 18, 0, 1), Some(TUN_IPV6), mtu);
        println!("TUN {name} 198.18.0.1/16 {TUN_IPV6}");

        let (packet_tx, mut packet_rx) = mpsc::channel(256);
        let recv_session = Arc::clone(&session);
        let receive = tokio::task::spawn_blocking(move || -> io::Result<()> {
            while !packet_tx.is_closed() {
                let packet = recv_session
                    .receive_blocking()
                    .map_err(|e| io::Error::other(format!("Wintun receive failed: {e}")))?;
                match packet_tx.try_reserve() {
                    Ok(permit) => permit.send(packet.bytes().to_vec()),
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
            Ok(())
        });

        run_data_plane(
            cfg,
            router,
            tcp,
            mtu,
            false,
            |cx| packet_rx.poll_recv(cx).map(Ok),
            move |raw| send_packet(&session, &raw),
        )
        .await?;
        receive.await??;
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Wintun packet stream closed",
        ))
    }
}

#[cfg(windows)]
fn windows_route_prefixes(cfg: &TunConfig) -> io::Result<std::collections::BTreeSet<ipnet::IpNet>> {
    if !cfg.auto_route {
        return Ok(Default::default());
    }
    let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
    if cfg.route_addresses.len() > 32 {
        return Err(invalid(
            "Windows TUN accepts at most 32 route-address entries",
        ));
    }
    let reserved: [ipnet::IpNet; 7] = [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/3",
        "::/127",
        "fe80::/10",
        "ff00::/8",
    ]
    .map(|prefix| prefix.parse().expect("valid reserved CIDR"));
    let mut prefixes = std::collections::BTreeSet::new();
    for route in &cfg.route_addresses {
        let route = route.trunc();
        if route.prefix_len() < 2
            || reserved
                .iter()
                .any(|r| r.contains(&route.network()) || route.contains(&r.network()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Windows TUN route {route} overlaps a reserved range or is a default/split-default route"
                ),
            ));
        }
        prefixes.insert(route);
    }
    Ok(prefixes)
}

#[cfg(windows)]
fn check_range(prefix: ipnet::IpNet, other: ipnet::IpNet, source: &str) -> io::Result<()> {
    if prefix.contains(&other.network()) || other.contains(&prefix.network()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            format!("TUN 网段 {prefix} 与 {source} ({other}) 重叠")));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) async fn validate_capture(
    active: &TunConfig,
    cfg: &crate::config::AppConfig,
    providers: &std::collections::HashMap<String, Vec<crate::config::ProxyConfig>>,
    check_only: bool,
) -> io::Result<Vec<String>> {
    let routes = windows_route_prefixes(active)?;
    let mut warnings = Vec::new();
    if routes.is_empty() { return Ok(warnings); }
    let mut ranges = vec![
        ("TUN IPv4", "198.18.0.0/15".parse::<ipnet::IpNet>().unwrap()),
        ("TUN IPv6", "fd00:a7e0:726f::/64".parse().unwrap()),
    ];
    for (source, socket) in [("控制接口", cfg.external_controller), ("Mixed", cfg.mixed),
        ("SOCKS", cfg.socks5), ("HTTP", cfg.http_connect)] {
        if let Some(addr) = socket {
            ranges.push((source, addr.ip().into()));
        }
    }
    for rule in &cfg.rules {
        use crate::config::RawRule;
        let dynamic_direct = |kind: &str, target: &str| {
            matches!(kind.to_ascii_uppercase().as_str(), "GEOIP" | "GEOSITE")
                && target.eq_ignore_ascii_case("DIRECT")
        };
        if warnings.is_empty() && match rule {
            RawRule::Structured { kind, target, .. } => dynamic_direct(kind, target),
            RawRule::Mihomo(raw) => {
                let mut fields = raw.split(',').map(str::trim);
                dynamic_direct(fields.next().unwrap_or_default(), fields.nth(1).unwrap_or_default())
            }
            RawRule::Mrs(_) => false,
        } {
            let note = if check_only { "未打开网卡" } else { "已启用出站绑定" };
            warnings.push(format!("无法静态校验 GEOIP/GEOSITE→DIRECT 与捕获网段的冲突（{note}）"));
        }
        let value = match rule {
            RawRule::Structured { kind, value, target, .. }
                if kind.to_ascii_lowercase().contains("cidr") && target.eq_ignore_ascii_case("DIRECT") => Some(value.as_str()),
            RawRule::Mihomo(raw) => {
                let mut fields = raw.split(',').map(str::trim);
                let kind = fields.next().unwrap_or_default();
                let value = fields.next();
                if kind.to_ascii_uppercase().starts_with("IP-CIDR") &&
                    fields.next().is_some_and(|v| v.eq_ignore_ascii_case("DIRECT")) { value } else { None }
            }
            _ => None,
        };
        if let Some(net) = value.and_then(|v| v.parse().ok()) {
            ranges.push(("DIRECT", net));
        }
    }
    for &route in &routes {
        for &(name, other) in &ranges { check_range(route, other, name)?; }
        for &other in routes.range(..route) { check_range(route, other, "其他捕获网段")?; }
    }
    let mut hosts = std::collections::BTreeSet::new();
    for proxy in cfg.proxies.iter().chain(providers.values().flatten()) {
        hosts.insert((true, proxy.server.clone()));
    }
    let dns = &cfg.dns;
    for server in dns.nameserver.iter().chain(&dns.default_nameserver)
        .chain(&dns.proxy_server_nameserver).chain(&dns.fallback)
        .chain(dns.nameserver_policy.values().flat_map(|v| v.as_slice())).chain(&dns.listen) {
        if server == "system" { continue; }
        let host = if let Ok(socket) = server.parse::<std::net::SocketAddr>() {
            socket.ip().to_string()
        } else if let Ok(url) = reqwest::Url::parse(server) {
            url.host_str().unwrap_or(server).trim_matches(['[', ']']).to_string()
        } else { server.clone() };
        hosts.insert((false, host));
    }
    use futures_util::{stream, StreamExt};
    async fn resolve((is_proxy, host): (bool, String)) -> (bool, String, Vec<std::net::SocketAddr>) {
        let result = tokio::time::timeout(std::time::Duration::from_secs(2),
            tokio::net::lookup_host((host.clone(), 0))).await;
        match result {
            Ok(Ok(addresses)) => (is_proxy, host, addresses.collect::<Vec<_>>()),
            _ => (is_proxy, host, vec![]),
        }
    }
    let mut checks = stream::iter(hosts).map(resolve).buffer_unordered(12);
    while let Some((is_proxy, host, addresses)) = checks.next().await {
        let source = if is_proxy { "代理服务器" } else { "DNS" };
        if addresses.is_empty() {
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable,
                format!("TUN 配置已拒绝：无法解析 {source} {host}，无法排除网段冲突。请检查 DNS 或使用 IP 地址。")));
        }
        for address in addresses {
            for &route in &routes { check_range(route, address.ip().into(), source)?; }
        }
    }
    Ok(warnings)
}

#[cfg(windows)]
struct WindowsRoutes {
    journal: journal::Journal,
    name: String,
    guid: u128,
    index: u32,
    installed: Vec<ipnet::IpNet>,
}

#[cfg(windows)]
impl WindowsRoutes {
    fn update(index: u32, action: &str, route: ipnet::IpNet) -> io::Result<()> {
        let (family, next_hop) = match route {
            ipnet::IpNet::V4(_) => ("ipv4", "nexthop=0.0.0.0"),
            ipnet::IpNet::V6(_) => ("ipv6", "nexthop=::"),
        };
        configure_wintun(
            &format!("{action} route {route}"),
            [
                family,
                action,
                "route",
                &format!("prefix={route}"),
                &format!("interface={index}"),
                next_hop,
                "store=active",
            ],
        )
    }
}

#[cfg(windows)]
impl Drop for WindowsRoutes {
    fn drop(&mut self) {
        for i in (0..self.installed.len()).rev() {
            if let Err(error) = Self::update(self.index, "delete", self.installed[i]) {
                eprintln!("[warn] {error}");
                continue;
            }
            self.installed.remove(i);
            if let Err(error) = self.journal.sync(self.index, &self.name, self.guid, &self.installed) {
                eprintln!("[warn] TUN journal: {error}");
            }
        }
    }
}

#[cfg(all(windows, test))]
mod windows_route_tests {
    use super::*;

    #[test]
    fn canonicalizes_scoped_routes_and_ignores_disabled_routes() {
        let mut cfg: TunConfig = serde_yaml::from_str(
            "auto-route: true\nroute-address: [203.0.113.8/24, 203.0.113.0/24, '2001:db8::7/64']",
        )
        .unwrap();
        assert_eq!(
            windows_route_prefixes(&cfg)
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["203.0.113.0/24", "2001:db8::/64"]
        );
        cfg.auto_route = false;
        assert!(windows_route_prefixes(&cfg).unwrap().is_empty());
    }

    #[test]
    fn capture_conflicts_name_the_source() {
        for (prefix, other, source) in [
            ("203.0.113.0/24", "203.0.113.4/32", "代理服务器"),
            ("223.5.5.0/24", "223.5.5.5/32", "DNS"),
            ("198.18.0.0/15", "198.18.0.0/15", "TUN IPv4"),
            ("10.1.0.0/16", "10.0.0.0/8", "DIRECT"),
        ] {
            let err = check_range(prefix.parse().unwrap(), other.parse().unwrap(), source).unwrap_err();
            assert!(err.to_string().contains(source) && err.to_string().contains(prefix));
        }
    }

    #[test]
    fn rejects_default_and_reserved_destinations() {
        for prefix in [
            "0.0.0.0/0",
            "128.0.0.0/1",
            "::/0",
            "127.0.0.1/32",
            "fe80::/64",
            "ff00::/8",
        ] {
            let cfg: TunConfig =
                serde_yaml::from_str(&format!("auto-route: true\nroute-address: ['{prefix}']"))
                    .unwrap();
            assert_eq!(
                windows_route_prefixes(&cfg).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}

#[cfg(windows)]
fn configure_wintun<const N: usize>(operation: &str, args: [&str; N]) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    let system_root = std::env::var_os("SystemRoot").ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "Windows SystemRoot is unavailable")
    })?;
    let command = std::path::PathBuf::from(system_root)
        .join("System32")
        .join("netsh.exe");
    let output = std::process::Command::new(command)
        .arg("interface")
        .args(args)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "Wintun {operation} configuration failed ({})",
            output.status
        )));
    }
    Ok(())
}

/// Shared Wintun/Linux forwarding. Only device I/O and link setup differ.
#[cfg(any(windows, target_os = "linux"))]
async fn run_data_plane(
    cfg: TunConfig,
    router: Arc<RwLock<Arc<Router>>>,
    mut tcp: tcp::TcpLayer,
    mtu: usize,
    linux_ipv4_only: bool,
    mut receive: impl FnMut(&mut std::task::Context<'_>) -> std::task::Poll<io::Result<Option<Vec<u8>>>>,
    send: impl Fn(Vec<u8>) + Clone + Send + Sync + 'static,
) -> io::Result<()> {
    use std::future::{Future, poll_fn};
    use std::task::Poll;
    use std::time::Duration;
    use tokio::io::{AsyncWriteExt, copy_bidirectional};
    use tokio::sync::Semaphore;
    use tokio::time::{Instant, sleep, timeout};

    let udp_slots = Arc::new(Semaphore::new(64));
    let direct_flows = udp_flow::FlowPool::default();
    let mut timer = Box::pin(sleep(Duration::ZERO));
    while let Some(packet) = tokio::select! {
        packet = poll_fn(&mut receive) => packet?,
        packet = poll_fn(|cx| {
            tcp.drive(cx, |dest, mut client| {
                if hijack_dns(&cfg.dns_hijack, true, dest) {
                    let shared = Arc::clone(&router);
                    return tokio::spawn(async move {
                        while let Ok(Ok(query)) = timeout(Duration::from_secs(4), crate::dns::read_frame(&mut client)).await {
                            let Some(reply) = crate::dns::listener_reply(&shared, &query).await else { break; };
                            if !matches!(timeout(Duration::from_secs(4), crate::dns::write_frame(&mut client, &reply)).await, Ok(Ok(()))) { break; }
                        }
                    }).abort_handle();
                }
                let router = router.read().unwrap().clone();
                tokio::spawn(async move {
                    let Ok(target) = Target::new(&dest.ip().to_string(), dest.port()) else {
                        return;
                    };
                    let (host, prefix) = if cfg.sniff_tcp
                        && router.outbounds().dns().lookup_fake_ip(dest.ip()).is_none()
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
            }, &send);
            if let Some(delay) = tcp.poll_delay() {
                timer.as_mut().reset(Instant::now() + delay);
                if timer.as_mut().poll(cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
            }
            Poll::Pending::<Option<Vec<u8>>>
        }) => packet,
    } {
        if packet.len() > mtu || (linux_ipv4_only && !linux_ipv4_ingress(&packet, mtu)) {
            continue;
        }
        // The TCP path validates the entire packet before giving it to smoltcp.
        if packet::IpPacket::parse(&packet)
            .is_some_and(|ip| ip.protocol == smoltcp::wire::IpProtocol::Tcp)
        {
            tcp.ingest(packet);
            continue;
        }
        let Some(datagram) = parse_udp_datagram(&packet) else {
            continue;
        };
        let Ok(permit) = Arc::clone(&udp_slots).try_acquire_owned() else {
            continue;
        };
        let hijack = hijack_dns(&cfg.dns_hijack, false, datagram.destination);
        let router = Arc::clone(&router);
        let send = send.clone();
        let direct_flows = direct_flows.clone();
        let UdpDatagram {
            source,
            destination,
            payload,
        } = datagram;
        tokio::spawn(async move {
            let _permit = permit;
            let payload = &packet[payload];
            if hijack {
                if let Some(reply) = crate::dns::listener_reply(&router, payload).await
                    && let Some(raw) = udp_reply(destination, source, &reply, mtu)
                {
                    send(raw);
                }
                return;
            }
            let shared_router = router;
            let router = shared_router.read().unwrap().clone();
            let Ok(target) = Target::new(&destination.ip().to_string(), destination.port()) else {
                return;
            };
            let (outbound, effective, _) = router.decide_udp(&target).await;
            let reply = match router
                .outbounds()
                .exchange_udp(&outbound, &effective, payload)
                .await
            {
                Ok(Some(reply)) => reply,
                Ok(None) => {
                    let Ok(peer) = direct_udp_peer(&effective, router.outbounds()).await else {
                        return;
                    };
                    if !shared_router
                        .read()
                        .is_ok_and(|current| Arc::ptr_eq(&current, &router))
                    {
                        return;
                    }
                    let key = udp_flow::FlowKey {
                        source,
                        destination,
                        peer,
                        generation: Arc::as_ptr(&router) as usize,
                    };
                    direct_flows.send(key, payload, move |reply| {
                        if !shared_router
                            .read()
                            .is_ok_and(|current| Arc::ptr_eq(&current, &router))
                        {
                            return false;
                        }
                        if let Some(raw) = udp_reply(destination, source, reply, mtu) {
                            send(raw);
                        }
                        true
                    });
                    return;
                }
                Err(_) => return,
            };
            if let Some(raw) = udp_reply(destination, source, &reply, mtu) {
                send(raw);
            }
        });
    }
    Ok(())
}

#[cfg(any(windows, target_os = "linux", test))]
fn linux_ipv4_ingress(raw: &[u8], mtu: usize) -> bool {
    use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};
    if raw.len() > mtu || raw.first().is_none_or(|byte| byte >> 4 != 4) {
        return false;
    }
    let Ok(ip) = Ipv4Packet::new_checked(raw) else {
        return false;
    };
    let source = ip.src_addr();
    let dest = ip.dst_addr();
    if ip.header_len() < 20
        || ip.more_frags()
        || ip.frag_offset() != 0
        || !ip.verify_checksum()
        || source.is_unspecified()
        || source.is_broadcast()
        || source.is_multicast()
        || dest.is_unspecified()
        || dest.is_broadcast()
        || dest.is_multicast()
    {
        return false;
    }
    match ip.next_header() {
        IpProtocol::Tcp => true, // TCP checksums are verified by smoltcp.
        IpProtocol::Udp => UdpPacket::new_checked(ip.payload()).is_ok_and(|udp| {
            udp.src_port() != 0
                && !matches!((udp.src_port(), udp.dst_port()), (67, 68) | (68, 67))
                && (udp.checksum() == 0 || udp.verify_checksum(&source.into(), &dest.into()))
        }),
        _ => false,
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn udp_reply(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Option<Vec<u8>> {
    let header = if source.is_ipv4() { 28 } else { 48 };
    if payload.len() > mtu.saturating_sub(header) {
        return None;
    }
    build_udp_packet(source, destination, payload)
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
    if let Ok(len) = u16::try_from(raw.len())
        && let Ok(mut packet) = session.allocate_send_packet(len)
    {
        packet.bytes_mut().copy_from_slice(raw);
        session.send_packet(packet);
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub async fn start_tun(_cfg: TunConfig, _router: Arc<RwLock<Arc<Router>>>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN mode is supported on Windows and Linux",
    ))
}

#[cfg(any(windows, target_os = "linux", test))]
async fn direct_udp_peer(target: &Target, outbounds: &OutboundManager) -> io::Result<SocketAddr> {
    outbounds.resolve_direct_udp(target).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn shared_udp_reply_respects_interface_mtu_for_both_ip_versions() {
        for (src, dst, header) in [
            ("192.0.2.1:53", "198.18.0.1:50500", 28),
            ("[2001:db8::1]:53", "[fd00::1]:50500", 48),
        ] {
            let src = src.parse().unwrap();
            let dst = dst.parse().unwrap();
            assert_eq!(
                udp_reply(src, dst, &vec![0; 1280 - header], 1280)
                    .unwrap()
                    .len(),
                1280
            );
            assert!(udp_reply(src, dst, &vec![0; 1281 - header], 1280).is_none());
        }
    }

    #[test]
    fn linux_ingress_accepts_only_supported_ipv4_packets() {
        let source = "198.18.0.1:50000".parse().unwrap();
        let destination = "192.0.2.1:53".parse().unwrap();
        let raw = build_udp_packet(source, destination, b"hello").unwrap();
        assert!(linux_ipv4_ingress(&raw, raw.len()));
        assert!(!linux_ipv4_ingress(&raw, raw.len() - 1));

        let mut bad = raw.clone();
        bad[11] ^= 1;
        assert!(!linux_ipv4_ingress(&bad, 1500));
        let mut bad = raw;
        bad[26..28].copy_from_slice(&1u16.to_be_bytes());
        assert!(!linux_ipv4_ingress(&bad, 1500));

        for (src, dst) in [
            ("[fd00::1]:50000", "[2001:db8::1]:53"),
            ("198.18.0.1:50000", "224.0.0.251:5353"),
            ("198.18.0.1:50000", "255.255.255.255:53"),
            ("198.18.0.1:68", "192.0.2.1:67"),
        ] {
            let raw =
                build_udp_packet(src.parse().unwrap(), dst.parse().unwrap(), b"hello").unwrap();
            assert!(!linux_ipv4_ingress(&raw, 1500), "accepted {src} -> {dst}");
        }
    }

    #[tokio::test]
    async fn direct_udp_peer_applies_the_local_listener_policy() {
        let outbounds = OutboundManager::new(
            vec![],
            &Default::default(),
            vec![],
            Arc::new(crate::dns::DnsResolver::new(&Default::default())),
            vec![5353],
        );
        let local = Target::new("::ffff:127.0.0.1", 5353).unwrap();
        assert_eq!(
            direct_udp_peer(&local, &outbounds)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let remote = Target::new("192.0.2.1", 5353).unwrap();
        assert_eq!(
            direct_udp_peer(&remote, &outbounds).await.unwrap(),
            "192.0.2.1:5353".parse().unwrap()
        );
    }

    #[test]
    fn dns_hijack_matches_transport_address_and_port() {
        let rules = ["any:53".into(), "tcp://[2001:db8::53]:53".into()];
        let v6 = "[2001:db8::53]:53".parse().unwrap();
        let v4 = "192.0.2.53:53".parse().unwrap();
        assert!(hijack_dns(&rules, true, v6));
        assert!(hijack_dns(&rules, false, v6));
        assert!(hijack_dns(&rules, false, v4));
        assert!(!hijack_dns(&rules, true, v4));
        assert!(!hijack_dns(
            &rules,
            false,
            "192.0.2.53:5353".parse().unwrap()
        ));
    }

    #[test]
    fn relays_ipv6_udp_with_a_valid_checksum() {
        let source = "[fd00:a7e0:726f::2]:53000".parse().unwrap();
        let destination = "[2001:db8::53]:53".parse().unwrap();
        let mut query = build_udp_packet(source, destination, b"query").unwrap();
        let end = query.len();
        query.extend_from_slice(b"trailing");
        let request = parse_udp_datagram(&query).unwrap();
        assert_eq!(request.source, source);
        assert_eq!(request.destination, destination);
        assert_eq!(&query[request.payload], b"query");

        let mut reply = build_udp_packet(destination, source, b"response!").unwrap();
        let parsed = parse_udp_datagram(&reply).unwrap();
        assert_eq!(parsed.source, destination);
        assert_eq!(parsed.destination, source);
        assert_eq!(&reply[parsed.payload], b"response!");
        reply[46..48].fill(0);
        assert!(parse_udp_datagram(&reply).is_none());

        assert!(parse_udp_datagram(&query[..end - 1]).is_none());
        let mut invalid = query.clone();
        invalid[6] = 44; // Fragment header, not UDP
        assert!(parse_udp_datagram(&invalid).is_none());
        invalid = query.clone();
        invalid[44..46].copy_from_slice(&7u16.to_be_bytes());
        assert!(parse_udp_datagram(&invalid).is_none());
        query[48] ^= 1;
        assert!(parse_udp_datagram(&query).is_none());
        assert!(build_udp_packet(source, destination, &[0; 65_488]).is_none());
        assert!(build_udp_packet(source, "192.0.2.1:53".parse().unwrap(), b"").is_none());
    }

    #[test]
    fn builds_and_parses_ipv4_udp_packet() {
        let source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 53000);
        let destination = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53);
        let mut packet = build_ipv4_udp_packet(source, destination, b"query").unwrap();

        // Extra bytes beyond the IPv4 packet must not be relayed.
        packet.extend_from_slice(b"trailing bytes");
        let parsed = parse_ipv4_udp_datagram(&packet).unwrap();
        assert_eq!(parsed.source, SocketAddr::V4(source));
        assert_eq!(parsed.destination, SocketAddr::V4(destination));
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
