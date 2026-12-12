use std::{io, net::SocketAddr};
use tokio::net::{TcpSocket, TcpStream};

#[cfg(windows)]
mod win {
    use std::{io, net::SocketAddr, os::windows::io::AsRawSocket, sync::OnceLock};
    static INDICES: OnceLock<[u32; 2]> = OnceLock::new();
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetBestInterfaceEx(dest: *const u8, index: *mut u32) -> u32;
    }
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, option: i32, data: *const u32, size: i32) -> i32;
        fn WSAGetLastError() -> i32;
        #[cfg(test)]
        fn getsockopt(s: usize, level: i32, option: i32, data: *mut u32, size: *mut i32) -> i32;
    }
    fn choose(v6: bool) -> u32 {
        // Query the pre-capture routing table without sending packets.
        let mut raw = [0u32; 8];
        raw[0] = if v6 { 23 } else { 2 };
        if v6 {
            raw[2] = 0x60470626;
            raw[3] = 0x00000047;
            raw[5] = 0x11110000
        } else {
            raw[1] = u32::from_ne_bytes([1, 1, 1, 1])
        }
        let mut index = 0;
        if unsafe { GetBestInterfaceEx(raw.as_ptr().cast(), &mut index) } == 0 {
            index
        } else {
            0
        }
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
pub use win::{bind, enable};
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
