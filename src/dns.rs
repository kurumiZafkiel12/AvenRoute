use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use tokio::net::{UdpSocket, lookup_host};
use tokio::time::timeout;

use crate::config::DnsConfig;

const DNS_TIMEOUT: Duration = Duration::from_secs(4);
const CACHE_TTL: Duration = Duration::from_secs(120);

#[derive(Clone)]
enum Upstream {
    Udp(SocketAddr),
    Doh(String),
}

struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

struct FakeIpPool {
    network: Ipv4Net,
    next_offset: u32,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
    filters: Vec<String>,
}

impl FakeIpPool {
    fn new(range: Option<&str>, filters: Vec<String>) -> Self {
        let network = range
            .and_then(|s| s.parse::<Ipv4Net>().ok())
            .unwrap_or_else(|| "198.18.0.1/16".parse().unwrap());
        Self {
            network,
            next_offset: 2,
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            filters,
        }
    }

    fn is_filtered(&self, domain: &str) -> bool {
        let lower = domain.to_ascii_lowercase();
        self.filters.iter().any(|pattern| {
            let p = pattern.trim().to_ascii_lowercase();
            if p == "*" {
                return true;
            }
            if let Some(suffix) = p.strip_prefix("*.") {
                return lower == suffix || lower.ends_with(&format!(".{suffix}"));
            }
            if let Some(suffix) = p.strip_prefix("+.") {
                return lower == suffix || lower.ends_with(&format!(".{suffix}"));
            }
            lower == p
        })
    }

    fn assign(&mut self, domain: &str) -> Option<Ipv4Addr> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        if self.is_filtered(&key) {
            return None;
        }
        if let Some(&ip) = self.domain_to_ip.get(&key) {
            return Some(ip);
        }
        let base = u32::from(self.network.network());
        let host_bits = 32u32.saturating_sub(u32::from(self.network.prefix_len()));
        let capacity = if host_bits >= 31 {
            u32::MAX
        } else {
            (1u32 << host_bits).saturating_sub(2).max(1)
        };
        let ip = Ipv4Addr::from(base.wrapping_add(self.next_offset));
        self.next_offset = if self.next_offset >= capacity {
            2
        } else {
            self.next_offset + 1
        };
        if let Some(old_domain) = self.ip_to_domain.insert(ip, key.clone()) {
            self.domain_to_ip.remove(&old_domain);
        }
        self.domain_to_ip.insert(key, ip);
        Some(ip)
    }

    fn lookup(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => self.ip_to_domain.get(&v4).cloned(),
            IpAddr::V6(_) => None,
        }
    }
}

pub struct DnsResolver {
    enabled: bool,
    fake_ip_enabled: bool,
    upstreams: Vec<Upstream>,
    cache: RwLock<HashMap<String, CacheEntry>>,
    fake_ip: RwLock<FakeIpPool>,
    http_client: reqwest::Client,
}

impl DnsResolver {
    pub fn new(config: &DnsConfig) -> Self {
        let mut upstreams = Vec::new();
        for server in config
            .nameserver
            .iter()
            .chain(config.fallback.iter())
            .chain(config.default_nameserver.iter())
        {
            if let Some(parsed) = parse_upstream(server) {
                upstreams.push(parsed);
            }
        }
        let fake_ip_enabled = config.enable
            && config
                .enhanced_mode
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("fake-ip"));
        let fake_ip = FakeIpPool::new(
            config.fake_ip_range.as_deref(),
            config.fake_ip_filter.clone(),
        );
        let http_client = reqwest::Client::builder()
            .timeout(DNS_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            enabled: config.enable && !upstreams.is_empty(),
            fake_ip_enabled,
            upstreams,
            cache: RwLock::new(HashMap::new()),
            fake_ip: RwLock::new(fake_ip),
            http_client,
        }
    }

    pub fn lookup_fake_ip(&self, ip: IpAddr) -> Option<String> {
        if !self.fake_ip_enabled {
            return None;
        }
        self.fake_ip.read().ok()?.lookup(ip)
    }

    #[allow(dead_code)]
    pub fn assign_fake_ip(&self, domain: &str) -> Option<Ipv4Addr> {
        if !self.fake_ip_enabled {
            return None;
        }
        self.fake_ip.write().ok()?.assign(domain)
    }

    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]);
        }

        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(cache) = self.cache.read()
            && let Some(entry) = cache.get(&key)
            && entry.expires_at > Instant::now()
        {
            return Ok(entry
                .ips
                .iter()
                .map(|&ip| SocketAddr::new(ip, port))
                .collect());
        }

        if self.enabled {
            for upstream in &self.upstreams {
                if let Ok(ips) = self.query_upstream(upstream, &key).await
                    && !ips.is_empty()
                {
                    if let Ok(mut cache) = self.cache.write() {
                        cache.insert(
                            key.clone(),
                            CacheEntry {
                                ips: ips.clone(),
                                expires_at: Instant::now() + CACHE_TTL,
                            },
                        );
                    }
                    return Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect());
                }
            }
        }

        // Fallback to system resolver
        let addrs: Vec<SocketAddr> = lookup_host((host, port)).await?.collect();
        if !addrs.is_empty()
            && let Ok(mut cache) = self.cache.write()
        {
            cache.insert(
                key,
                CacheEntry {
                    ips: addrs.iter().map(|a| a.ip().to_canonical()).collect(),
                    expires_at: Instant::now() + CACHE_TTL,
                },
            );
        }
        Ok(addrs)
    }

    async fn query_upstream(&self, upstream: &Upstream, domain: &str) -> io::Result<Vec<IpAddr>> {
        let mut results = Vec::new();
        // Query A record first, then AAAA
        for qtype in [1u16, 28u16] {
            let query = build_dns_query(domain, qtype)?;
            let response = match upstream {
                Upstream::Udp(addr) => query_udp(*addr, &query).await,
                Upstream::Doh(url) => query_doh(&self.http_client, url, &query).await,
            };
            if let Ok(packet) = response {
                results.extend(parse_dns_response(&packet));
            }
        }
        Ok(results)
    }
}

fn parse_upstream(raw: &str) -> Option<Upstream> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("system") {
        return None;
    }
    if trimmed.starts_with("https://") {
        return Some(Upstream::Doh(trimmed.to_owned()));
    }
    let stripped = trimmed
        .strip_prefix("udp://")
        .unwrap_or(trimmed);
    if let Ok(addr) = stripped.parse::<SocketAddr>() {
        return Some(Upstream::Udp(addr));
    }
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return Some(Upstream::Udp(SocketAddr::new(ip, 53)));
    }
    None
}

async fn query_udp(server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(server).await?;
    timeout(DNS_TIMEOUT, socket.send(query))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP send timeout"))??;
    let mut buf = vec![0u8; 1500];
    let n = timeout(DNS_TIMEOUT, socket.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP recv timeout"))??;
    buf.truncate(n);
    Ok(buf)
}

async fn query_doh(client: &reqwest::Client, url: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    let resp = client
        .post(url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("DoH error: {e}")))?;
    if !resp.status().is_success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("DoH HTTP status {}", resp.status()),
        ));
    }
    resp.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("DoH read error: {e}")))
}

fn build_dns_query(domain: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(64);
    let txid: u16 = rand::random();
    packet.extend_from_slice(&txid.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    packet.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN, NS, AR = 0
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS label"));
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0); // Root label
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(packet)
}

fn parse_dns_response(packet: &[u8]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if packet.len() < 12 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12;

    // Skip questions
    for _ in 0..qdcount {
        offset = match skip_dns_name(packet, offset) {
            Some(next) => next + 4,
            None => return ips,
        };
        if offset > packet.len() {
            return ips;
        }
    }

    // Parse answers
    for _ in 0..ancount {
        offset = match skip_dns_name(packet, offset) {
            Some(next) => next,
            None => break,
        };
        if offset + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            break;
        }
        if rclass == 1 {
            if rtype == 1 && rdlength == 4 {
                let ip = Ipv4Addr::new(
                    packet[offset],
                    packet[offset + 1],
                    packet[offset + 2],
                    packet[offset + 3],
                );
                ips.push(IpAddr::V4(ip));
            } else if rtype == 28 && rdlength == 16 {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&packet[offset..offset + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(bytes)));
            }
        }
        offset += rdlength;
    }

    ips
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0;
    while offset < packet.len() {
        let len = packet[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if offset + 2 <= packet.len() {
                Some(offset + 2)
            } else {
                None
            };
        }
        offset += 1 + usize::from(len);
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_roundtrip_and_filter() {
        let mut pool = FakeIpPool::new(
            Some("198.18.0.1/16"),
            vec!["*.lan".to_owned(), "localhost".to_owned()],
        );
        assert!(pool.assign("localhost").is_none());
        assert!(pool.assign("router.lan").is_none());
        let ip = pool.assign("example.com").unwrap();
        assert_eq!(pool.assign("EXAMPLE.COM").unwrap(), ip);
        assert_eq!(pool.lookup(IpAddr::V4(ip)).as_deref(), Some("example.com"));
    }

    #[test]
    fn dns_query_packet_format() {
        let packet = build_dns_query("example.com", 1).unwrap();
        assert!(packet.len() > 12);
        assert_eq!(&packet[4..6], &[0, 1]);
    }
}
