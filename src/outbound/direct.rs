use std::io;
use std::net::SocketAddr;

use tokio::net::TcpStream;

use crate::dns::DnsResolver;
use crate::outbound::tls::BoxStream;
use crate::route::Target;

pub async fn connect_direct(
    target: &Target,
    dns: &DnsResolver,
    blocked_local_ports: &[u16],
) -> io::Result<BoxStream> {
    let addrs = match target.ip() {
        Some(ip) => vec![SocketAddr::new(ip, target.port())],
        None => {
            let host = target.dns_name();
            dns.resolve(&host, target.port()).await?
        }
    };
    connect_direct_addrs(&addrs, blocked_local_ports).await
}

pub async fn connect_direct_addrs(
    addrs: &[SocketAddr],
    blocked_local_ports: &[u16],
) -> io::Result<BoxStream> {
    let mut last_err = None;
    for &addr in addrs {
        if addr.ip().is_loopback() && blocked_local_ports.contains(&addr.port()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "blocked proxy loopback self-connection",
            ));
        }
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(Box::new(stream));
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "no destination addresses")
    }))
}
