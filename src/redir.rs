use crate::target::Target;
use std::io;
use tokio::net::TcpStream;

#[cfg(target_os = "linux")]
pub fn original(stream: &TcpStream) -> io::Result<Target> {
    use std::{net::Ipv4Addr, os::fd::AsRawFd};
    let mut addr = std::mem::MaybeUninit::<libc::sockaddr_in>::uninit();
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: live TCP fd, writable structure and exact buffer length.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            addr.as_mut_ptr().cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::sockaddr_in>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: getsockopt returned a complete sockaddr_in.
    let addr = unsafe { addr.assume_init() };
    let ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
    let port = u16::from_be(addr.sin_port);
    if addr.sin_family as i32 != libc::AF_INET
        || ip.is_unspecified()
        || ip.is_multicast()
        || stream.local_addr()? == std::net::SocketAddr::from((ip, port))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected redirected IPv4 TCP connection",
        ));
    }
    Target::new(&ip.to_string(), port)
}

#[cfg(not(target_os = "linux"))]
pub fn original(_: &TcpStream) -> io::Result<Target> {
    Err(io::ErrorKind::Unsupported.into())
}
