use std::{io, net::SocketAddr};
use tokio::net::{TcpSocket, TcpStream};

#[cfg(windows)]
mod win {
    use std::{io, net::SocketAddr, os::windows::io::AsRawSocket, sync::OnceLock};
    static INDICES: OnceLock<[u32; 2]> = OnceLock::new();
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, option: i32, data: *const u32, size: i32) -> i32;
        fn WSAGetLastError() -> i32;
        #[cfg(test)]
        fn getsockopt(s: usize, level: i32, option: i32, data: *mut u32, size: *mut i32) -> i32;
    }
    fn choose(v6: bool) -> u32 {
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::*,
            Networking::WinSock::{AF_INET, AF_INET6},
        };
        let family = if v6 { AF_INET6 } else { AF_INET };
        let mut table = std::ptr::null_mut();
        // SAFETY: IP Helper owns the flexible array until FreeMibTable below.
        unsafe {
            if GetIpForwardTable2(family, &mut table) != 0 || table.is_null() {
                return 0;
            }
            let rows = std::slice::from_raw_parts(
                std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*table).NumEntries as usize,
            );
            let best = rows
                .iter()
                .filter(|r| r.DestinationPrefix.PrefixLength == 0)
                .filter_map(|r| {
                    let mut nic = MIB_IF_ROW2 {
                        InterfaceIndex: r.InterfaceIndex,
                        ..Default::default()
                    };
                    if GetIfEntry2(&mut nic) != 0
                        || nic.OperStatus != 1
                        || nic.InterfaceAndOperStatusFlags._bitfield & 1 == 0
                    {
                        return None;
                    }
                    let mut ip = MIB_IPINTERFACE_ROW {
                        Family: family,
                        InterfaceIndex: r.InterfaceIndex,
                        ..Default::default()
                    };
                    if GetIpInterfaceEntry(&mut ip) != 0 {
                        return None;
                    }
                    Some((ip.Metric.saturating_add(r.Metric), r.InterfaceIndex))
                })
                .min();
            FreeMibTable(table.cast());
            best.map_or(0, |(_, id)| id)
        }
    }
    pub fn active() -> bool {
        INDICES.get().is_some()
    }
    pub async fn resolve(host: &str) -> io::Result<Vec<SocketAddr>> {
        use windows_sys::Win32::NetworkManagement::Dns::*;
        let ids = *INDICES.get().ok_or(io::ErrorKind::NotConnected)?;
        let name: Vec<u16> = host.encode_utf16().chain([0]).collect();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            for (kind, index) in [(DNS_TYPE_A, ids[0]), (DNS_TYPE_AAAA, ids[1])] {
                if index == 0 {
                    continue;
                }
                let req = DNS_QUERY_REQUEST {
                    Version: DNS_QUERY_REQUEST_VERSION1,
                    QueryName: name.as_ptr(),
                    QueryType: kind,
                    InterfaceIndex: index,
                    ..Default::default()
                };
                let mut res = DNS_QUERY_RESULT {
                    Version: DNS_QUERY_RESULTS_VERSION1,
                    ..Default::default()
                };
                // SAFETY: synchronous request, name lives through the call. Use the record type to select the union member.
                unsafe {
                    let status = DnsQueryEx(&req, &mut res, std::ptr::null_mut());
                    let mut ptr = res.pQueryRecords;
                    while status == 0 && !ptr.is_null() {
                        let r = &*ptr;
                        if r.wType == kind {
                            if kind == DNS_TYPE_A {
                                out.push(SocketAddr::from((r.Data.A.IpAddress.to_ne_bytes(), 0)))
                            } else {
                                out.push(SocketAddr::from((r.Data.AAAA.Ip6Address.IP6Byte, 0)))
                            }
                        }
                        ptr = r.pNext;
                    }
                    if !res.pQueryRecords.is_null() {
                        DnsFree(res.pQueryRecords.cast(), DnsFreeRecordList)
                    }
                }
            }
            if out.is_empty() {
                Err(io::ErrorKind::NotFound.into())
            } else {
                Ok(out)
            }
        })
        .await?
    }
    pub fn enable() -> io::Result<()> {
        let ids = INDICES.get_or_init(|| [choose(false), choose(true)]);
        if *ids == [0, 0] {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "TUN: 无可用出口接口",
            ));
        }
        eprintln!(
            "[tun] pre-capture interfaces IPv4={} IPv6={}",
            ids[0], ids[1]
        );
        Ok(())
    }
    fn apply(socket: usize, v6: bool, index: u32) -> io::Result<()> {
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "TUN: 无对应地址族的出口接口",
            ));
        }
        let value = if v6 { index } else { index.to_be() };
        if unsafe { setsockopt(socket, if v6 { 41 } else { 0 }, 31, &value, 4) } != 0 {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }
    pub fn bind(s: &impl AsRawSocket, addr: SocketAddr) -> io::Result<()> {
        if let Some(ids) = INDICES.get()
            && !addr.ip().is_loopback()
        {
            apply(
                s.as_raw_socket() as usize,
                addr.is_ipv6(),
                ids[addr.is_ipv6() as usize],
            )?;
        }
        Ok(())
    }
    #[test]
    fn windows_interface_roundtrip() {
        let id = choose(false);
        // Hosted runners can have only virtual NICs. Exercise Winsock on loopback there.
        let id = if id == 0 { 1 } else { id };
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let raw = s.as_raw_socket() as usize;
        apply(raw, false, id).unwrap();
        let mut read = 0;
        let mut size = 4;
        assert_eq!(unsafe { getsockopt(raw, 0, 31, &mut read, &mut size) }, 0);
        // Winsock returns the interface index in host order on readback.
        assert_eq!(read, id);
        println!("IP_UNICAST_IF={id}");
    }
}
#[cfg(windows)]
pub use win::{active, bind, enable, resolve};
#[cfg(not(windows))]
pub fn bind<T>(_: &T, _: SocketAddr) -> io::Result<()> {
    Ok(())
}
pub async fn tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    let s = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    bind(&s, addr)?;
    s.connect(addr).await
}
pub async fn any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::ErrorKind::NotFound.into();
    for &a in addrs {
        match tcp(a).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}
pub fn quic(local: SocketAddr, remote: SocketAddr) -> io::Result<quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(local)?;
    bind(&socket, remote)?;
    socket.set_nonblocking(true)?;
    quinn::Endpoint::new(
        Default::default(),
        None,
        socket,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
}
