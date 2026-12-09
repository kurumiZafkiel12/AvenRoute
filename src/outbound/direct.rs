use std::io;
use std::net::SocketAddr;

use tokio::net::TcpStream;

use crate::dns::DnsResolver;
use crate::outbound::OutboundManager;
use crate::outbound::tls::BoxStream;
use crate::route::Target;

async fn resolve_direct_addrs(target: &Target, dns: &DnsResolver) -> io::Result<Vec<SocketAddr>> {
    match target.ip() {
        Some(ip) => Ok(vec![SocketAddr::new(ip, target.port())]),
        None => dns.resolve(&target.dns_name(), target.port()).await,
    }
}

fn check_local_destination(addr: SocketAddr, blocked_local_ports: &[u16]) -> io::Result<()> {
    let ip = addr.ip().to_canonical();
    // Unspecified destinations can also reach local listeners on some platforms.
    if (ip.is_loopback() || ip.is_unspecified()) && blocked_local_ports.contains(&addr.port()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "blocked direct destination on a local listener port",
        ));
    }
    Ok(())
}

impl OutboundManager {
    pub(crate) async fn resolve_direct_udp(&self, target: &Target) -> io::Result<SocketAddr> {
        let addr = resolve_direct_addrs(target, self.dns())
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no destination addresses"))?;
        check_local_destination(addr, &self.blocked_local_ports)?;
        Ok(addr)
    }
}

pub async fn connect_direct(
    target: &Target,
    dns: &DnsResolver,
    blocked_local_ports: &[u16],
) -> io::Result<BoxStream> {
    let addrs = resolve_direct_addrs(target, dns).await?;
    connect_direct_addrs(&addrs, blocked_local_ports).await
}

pub async fn connect_direct_addrs(
    addrs: &[SocketAddr],
    blocked_local_ports: &[u16],
) -> io::Result<BoxStream> {
    let mut last_err = None;
    for &addr in addrs {
        check_local_destination(addr, blocked_local_ports)?;
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(Box::new(stream));
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no destination addresses")))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::config::DnsConfig;
    use crate::outbound::OutboundManager;

    fn manager() -> OutboundManager {
        OutboundManager::new(
            vec![],
            &HashMap::new(),
            vec![],
            Arc::new(DnsResolver::new(&DnsConfig {
                system_resolver_fallback: Some(true),
                ..Default::default()
            })),
            vec![5353],
        )
    }

    #[tokio::test]
    async fn direct_udp_checks_literal_destinations() {
        let manager = manager();
        for host in ["127.1.2.3", "::1", "::ffff:127.1.2.3", "0.0.0.0", "::"] {
            let target = Target::new(host, 5353).unwrap();
            let err = manager.resolve_direct_udp(&target).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{host}");
        }
        for (host, port) in [("127.0.0.1", 5354), ("192.0.2.1", 5353)] {
            let target = Target::new(host, port).unwrap();
            assert_eq!(
                manager.resolve_direct_udp(&target).await.unwrap(),
                SocketAddr::new(host.parse().unwrap(), port)
            );
        }
    }

    #[tokio::test]
    async fn direct_udp_checks_resolved_destinations() {
        let manager = manager();
        let target = Target::new("localhost", 5353).unwrap();
        let err = manager.resolve_direct_udp(&target).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn direct_guard_checks_mapped_socket_addresses() {
        let addr = "[::ffff:127.1.2.3]:5353".parse().unwrap();
        assert_eq!(
            check_local_destination(addr, &[5353]).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
