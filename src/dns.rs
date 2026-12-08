use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use tokio::net::{UdpSocket, lookup_host};
use tokio::time::timeout;

use crate::config::{DnsConfig, RawRule};
use crate::outbound::tls::build_rustls_client_config;

mod domain_set;
mod transport;
use domain_set::{DomainSet, GeoSite};
use transport::{DoqServer, SecureServer, query_doh, query_doq};

const DNS_TIMEOUT: Duration = Duration::from_secs(4);
const CACHE_TTL: Duration = Duration::from_secs(120);

enum Upstream {
    Udp(SocketAddr),
    Doh(String),
    Dot(SecureServer),
    Doq(Box<DoqServer>),
    System,
}

struct DnsPolicy {
    matcher: PolicyMatcher,
    upstreams: Arc<[Upstream]>,
}

enum PolicyMatcher {
    Pattern(DomainPattern),
    Set(Arc<DomainSet>),
}

impl PolicyMatcher {
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Pattern(pattern) => pattern.matches(host),
            Self::Set(set) => set.matches(host),
        }
    }

    fn priority(&self) -> (u8, usize, bool) {
        match self {
            Self::Pattern(pattern) => {
                let (exact, length, wildcard) = pattern.priority();
                (if exact { 2 } else { 1 }, length, wildcard)
            }
            Self::Set(_) => (0, 0, false),
        }
    }
}

enum DomainPattern {
    Exact(String),
    DomainAndSubdomains(String),
    OneLabel(String),
}

impl DomainPattern {
    fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw == "*" {
            return Some(Self::OneLabel(String::new()));
        }
        if let Some(suffix) = raw.strip_prefix("+.") {
            return crate::route::normalize_domain(suffix).map(Self::DomainAndSubdomains);
        }
        if let Some(suffix) = raw.strip_prefix("*.") {
            return crate::route::normalize_domain(suffix).map(Self::OneLabel);
        }
        crate::route::normalize_domain(raw).map(Self::Exact)
    }

    fn priority(&self) -> (bool, usize, bool) {
        match self {
            Self::Exact(domain) => (true, domain.len(), false),
            Self::OneLabel(domain) => (false, domain.len(), true),
            Self::DomainAndSubdomains(domain) => (false, domain.len(), false),
        }
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(domain) => host == domain,
            Self::DomainAndSubdomains(domain) => {
                host == domain
                    || host
                        .strip_suffix(domain)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Self::OneLabel(domain) if domain.is_empty() => !host.contains('.'),
            Self::OneLabel(domain) => host
                .strip_suffix(domain)
                .and_then(|prefix| prefix.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.')),
        }
    }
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
    policies: Vec<DnsPolicy>,
    bootstrap_servers: Vec<SocketAddr>,
    encrypted_required: bool,
    pub warnings: Vec<String>,
    cache: RwLock<HashMap<String, CacheEntry>>,
    fake_ip: RwLock<FakeIpPool>,
    http_client: Option<reqwest::Client>,
    tls_config: Arc<rustls::ClientConfig>,
}

impl DnsResolver {
    #[cfg(test)]
    pub fn new(config: &DnsConfig) -> Self {
        Self::with_domain_sets(config, &HashMap::new(), None)
    }

    pub fn with_domain_sets(
        config: &DnsConfig,
        rule_sets: &HashMap<String, Vec<RawRule>>,
        base: Option<&Path>,
    ) -> Self {
        let mut warnings = Vec::new();
        let ordinary = if config.nameserver.is_empty() && config.fallback.is_empty() {
            config.default_nameserver.as_slice()
        } else {
            &[]
        };
        let general_servers = config
            .nameserver
            .iter()
            .chain(&config.fallback)
            .chain(ordinary);
        let encrypted_required = general_servers.clone().any(|server| {
            let server = server.trim();
            server.starts_with("tls://") || server.starts_with("quic://")
        });
        let upstreams = parse_upstreams(general_servers, &mut warnings);
        let bootstrap_servers = config
            .default_nameserver
            .iter()
            .filter_map(|server| match parse_upstream(server) {
                Some(Upstream::Udp(addr)) => Some(addr),
                _ => None,
            })
            .collect();
        let mut policies = Vec::new();
        let mut loaded_sets: HashMap<String, Arc<DomainSet>> = HashMap::new();
        let mut geosite = None;
        for (keys, servers) in &config.nameserver_policy {
            let upstreams: Arc<[Upstream]> =
                parse_upstreams(servers.as_slice(), &mut warnings).into();
            for key in keys.split(',').map(str::trim) {
                let matcher = if let Some(set) = loaded_sets.get(key) {
                    Some(PolicyMatcher::Set(Arc::clone(set)))
                } else if let Some(name) = key.strip_prefix("rule-set:") {
                    rule_sets
                        .get(name)
                        .map(|rules| DomainSet::from_provider(rules))
                        .and_then(|set| cache_policy_set(&mut loaded_sets, key, set))
                } else if let Some(selector) = key.strip_prefix("geosite:") {
                    let database = geosite.get_or_insert_with(|| {
                        let Some(path) = config.geosite_path.as_deref() else {
                            warnings.push("geosite selectors require dns.geosite-path".to_owned());
                            return None;
                        };
                        let path = base.unwrap_or_else(|| Path::new(".")).join(path);
                        match GeoSite::load(&path) {
                            Ok(database) => Some(database),
                            Err(error) => {
                                warnings.push(format!("could not load geosite database: {error}"));
                                None
                            }
                        }
                    });
                    database
                        .as_ref()
                        .and_then(|database| database.select(selector))
                        .and_then(|set| cache_policy_set(&mut loaded_sets, key, set))
                } else {
                    DomainPattern::parse(key).map(PolicyMatcher::Pattern)
                };
                if let Some(matcher) = matcher {
                    policies.push(DnsPolicy {
                        matcher,
                        upstreams: Arc::clone(&upstreams),
                    });
                } else {
                    warnings.push(format!(
                        "invalid or unavailable nameserver-policy selector `{key}`"
                    ));
                }
            }
        }
        policies.sort_by_key(|policy| std::cmp::Reverse(policy.matcher.priority()));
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
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok();

        Self {
            enabled: config.enable,
            fake_ip_enabled,
            upstreams,
            policies,
            bootstrap_servers,
            encrypted_required,
            warnings,
            cache: RwLock::new(HashMap::new()),
            fake_ip: RwLock::new(fake_ip),
            http_client,
            tls_config: Arc::new(build_rustls_client_config(false, &[])),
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
            let policy = self
                .policies
                .iter()
                .find(|policy| policy.matcher.matches(&key));
            let servers = policy.map_or(self.upstreams.as_slice(), |policy| {
                policy.upstreams.as_ref()
            });
            let mut last_error =
                io::Error::new(io::ErrorKind::NotFound, "DNS server returned no addresses");
            for upstream in servers {
                match self.query_upstream(upstream, &key).await {
                    Ok(ips) if !ips.is_empty() => {
                        if let Ok(mut cache) = self.cache.write() {
                            cache.insert(
                                key.clone(),
                                CacheEntry {
                                    ips: ips.clone(),
                                    expires_at: Instant::now() + CACHE_TTL,
                                },
                            );
                        }
                        return Ok(ips
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect());
                    }
                    Ok(_) => {}
                    Err(error) => last_error = error,
                }
            }
            if policy.is_some() || self.encrypted_required {
                return Err(last_error);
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
        let mut a = build_dns_query(domain, 1)?;
        let mut aaaa = build_dns_query(domain, 28)?;
        let (r4, r6) = match upstream {
            Upstream::Udp(addr) => {
                tokio::join!(timed(query_udp(*addr, &a)), timed(query_udp(*addr, &aaaa)))
            }
            Upstream::Doh(url) => {
                let client = self
                    .http_client
                    .as_ref()
                    .ok_or_else(|| io::Error::other("DoH client initialization failed"))?;
                tokio::join!(
                    timed(query_doh(client, url, &a)),
                    timed(query_doh(client, url, &aaaa))
                )
            }
            Upstream::Dot(server) => {
                let addresses = timed(server.addresses(self)).await?;
                tokio::join!(
                    timed(server.query_dot(self, &addresses, &a)),
                    timed(server.query_dot(self, &addresses, &aaaa)),
                )
            }
            Upstream::Doq(server) => {
                a[..2].fill(0);
                aaaa[..2].fill(0);
                let connection = timed(server.connection(self)).await?;
                tokio::join!(
                    timed(query_doq(&connection, &a)),
                    timed(query_doq(&connection, &aaaa))
                )
            }
            Upstream::System => {
                let addrs = timeout(DNS_TIMEOUT, lookup_host((domain, 0))).await??;
                return Ok(addrs.map(|addr| addr.ip()).collect());
            }
        };
        collect_answers(r4, &a, r6, &aaaa)
    }

    async fn bootstrap(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if self.bootstrap_servers.is_empty() {
            return Ok(lookup_host((host, port)).await?.collect());
        }
        for &server in &self.bootstrap_servers {
            let a = build_dns_query(host, 1)?;
            let aaaa = build_dns_query(host, 28)?;
            let (r4, r6) = tokio::join!(query_udp(server, &a), query_udp(server, &aaaa));
            if let Ok(ips) = collect_answers(r4, &a, r6, &aaaa)
                && !ips.is_empty()
            {
                return Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "DNS bootstrap returned no addresses",
        ))
    }
}

fn cache_policy_set(
    sets: &mut HashMap<String, Arc<DomainSet>>,
    key: &str,
    set: DomainSet,
) -> Option<PolicyMatcher> {
    if set.is_empty() {
        return None;
    }
    let set = Arc::new(set);
    sets.insert(key.to_owned(), Arc::clone(&set));
    Some(PolicyMatcher::Set(set))
}

async fn timed<T>(future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(DNS_TIMEOUT, future).await?
}

fn collect_answers(
    r4: io::Result<Vec<u8>>,
    a: &[u8],
    r6: io::Result<Vec<u8>>,
    aaaa: &[u8],
) -> io::Result<Vec<IpAddr>> {
    let first = r4.and_then(|packet| parse_dns_response(&packet, a));
    let second = r6.and_then(|packet| parse_dns_response(&packet, aaaa));
    match (first, second) {
        (Ok(mut v4), Ok(v6)) => {
            v4.extend(v6);
            Ok(v4)
        }
        (Ok(ips), Err(_)) | (Err(_), Ok(ips)) if !ips.is_empty() => Ok(ips),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

fn parse_upstreams<'a>(
    servers: impl IntoIterator<Item = &'a String>,
    warnings: &mut Vec<String>,
) -> Vec<Upstream> {
    servers
        .into_iter()
        .filter_map(|server| {
            let parsed = parse_upstream(server);
            if parsed.is_none() {
                warnings.push("ignored invalid or unsupported DNS upstream".to_owned());
            }
            parsed
        })
        .collect()
}

fn parse_upstream(raw: &str) -> Option<Upstream> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("system") {
        return Some(Upstream::System);
    }
    if trimmed.starts_with("https://") {
        let url = reqwest::Url::parse(trimmed).ok()?;
        if url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        return Some(Upstream::Doh(url.into()));
    }
    if let Some(authority) = trimmed.strip_prefix("tls://") {
        return SecureServer::parse(authority, false).map(Upstream::Dot);
    }
    if let Some(authority) = trimmed.strip_prefix("quic://") {
        return SecureServer::parse(authority, true)
            .map(|server| Upstream::Doq(Box::new(DoqServer::new(server))));
    }
    let stripped = trimmed.strip_prefix("udp://").unwrap_or(trimmed);
    if let Ok(addr) = stripped.parse::<SocketAddr>() {
        return (addr.port() != 0).then_some(Upstream::Udp(addr));
    }
    stripped
        .parse::<IpAddr>()
        .ok()
        .map(|ip| Upstream::Udp(SocketAddr::new(ip, 53)))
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

fn build_dns_query(domain: &str, qtype: u16) -> io::Result<Vec<u8>> {
    if domain.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS name too long",
        ));
    }
    let mut packet = Vec::with_capacity(64);
    let txid: u16 = rand::random();
    packet.extend_from_slice(&txid.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    packet.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN, NS, AR = 0
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS label",
            ));
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0); // Root label
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(packet)
}

fn parse_dns_response(packet: &[u8], query: &[u8]) -> io::Result<Vec<IpAddr>> {
    let mut ips = Vec::new();
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid DNS response");
    if packet.len() < 12
        || packet[..2] != query[..2]
        || packet[2] & 0xfa != 0x80
        || packet[4..6] != [0, 1]
    {
        return Err(invalid());
    }
    let question_end = skip_dns_name(packet, 12).ok_or_else(invalid)? + 4;
    if !packet
        .get(12..question_end)
        .is_some_and(|question| question.eq_ignore_ascii_case(&query[12..]))
    {
        return Err(invalid());
    }
    let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
    match packet[3] & 0x0f {
        0 => {}
        3 => return Ok(ips), // NXDOMAIN
        _ => return Err(io::Error::other("DNS upstream returned an error response")),
    }
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = question_end;

    // Parse answers
    for _ in 0..ancount {
        offset = match skip_dns_name(packet, offset) {
            Some(next) => next,
            None => return Err(invalid()),
        };
        if offset + 10 > packet.len() {
            return Err(invalid());
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return Err(invalid());
        }
        if rclass == 1 && rtype == qtype {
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

    Ok(ips)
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

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn tls_fixture() -> (Arc<rustls::ClientConfig>, rustls::ServerConfig) {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

        // These public fixture files include a test-only localhost key.
        let root = include_bytes!("../tests/fixtures/dns-test-ca.der");
        let leaf = include_bytes!("../tests/fixtures/dns-test-server.der");
        let key = include_bytes!("../tests/fixtures/dns-test-server-key.der");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(root.as_slice())).unwrap();
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.as_slice())],
                PrivatePkcs8KeyDer::from(key.as_slice()).into(),
            )
            .unwrap();
        (Arc::new(client), server)
    }

    fn answer(query: &[u8], last_octet: u8) -> Vec<u8> {
        let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
        let mut response = query.to_vec();
        response[2..4].copy_from_slice(&[0x81, 0x80]);
        if qtype == 1 {
            response[7] = 1;
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            response.extend_from_slice(&[192, 0, 2, last_octet]);
        }
        response
    }

    async fn udp_fixture(octet: u8) -> (SocketAddr, tokio::task::JoinHandle<usize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut query = [0; 512];
            let mut replies = 0;
            while let Ok(Ok((n, peer))) =
                timeout(Duration::from_millis(300), socket.recv_from(&mut query)).await
            {
                socket
                    .send_to(&answer(&query[..n], octet), peer)
                    .await
                    .unwrap();
                replies += 1;
            }
            replies
        });
        (address, handle)
    }

    #[tokio::test]
    async fn policy_selects_exact_suffix_and_wildcard_without_unlisted_fallback() {
        let (regular, regular_calls) = udp_fixture(10).await;
        let (suffix, suffix_calls) = udp_fixture(20).await;
        let (exact, exact_calls) = udp_fixture(30).await;
        let yaml = format!(
            r#"
enable: true
nameserver: ["{regular}"]
nameserver-policy:
    "+.example.test": ["{suffix}"]
    "*.other.test, exact.other.test": "{exact}"
    "match.example.test": "{exact}"
    "blocked.example.test": ["tls://invalid.example:0"]
"#
        );
        let config: DnsConfig = serde_yaml::from_str(&yaml).unwrap();
        let dns = DnsResolver::new(&config);
        for (host, expected) in [
            ("EXAMPLE.TEST.", 20),
            ("a.b.example.test", 20),
            ("match.example.test", 30),
            ("www.other.test", 30),
            ("a.b.other.test", 10),
            ("notexample.test", 10),
        ] {
            let result = dns.resolve(host, 443).await.unwrap();
            assert_eq!(
                result,
                [SocketAddr::new(
                    Ipv4Addr::new(192, 0, 2, expected).into(),
                    443
                )]
            );
        }
        assert!(dns.resolve("blocked.example.test", 443).await.is_err());
        assert_eq!(regular_calls.await.unwrap(), 4);
        assert_eq!(suffix_calls.await.unwrap(), 4);
        assert_eq!(exact_calls.await.unwrap(), 4);
    }

    #[tokio::test]
    async fn policy_selects_rule_provider_domains() {
        let (regular, regular_calls) = udp_fixture(10).await;
        let (policy, policy_calls) = udp_fixture(20).await;
        let config: DnsConfig = serde_yaml::from_str(&format!(
            "enable: true\nnameserver: ['{regular}']\nnameserver-policy:\n  'rule-set:test': '{policy}'"
        )).unwrap();
        let providers = HashMap::from([("test".to_owned(), vec![
            RawRule::Structured {
                kind: "DOMAIN-SUFFIX".to_owned(),
                value: "controlled.test".to_owned(),
                target: String::new(),
                no_resolve: false,
            },
            RawRule::Structured {
                kind: "IP-CIDR".to_owned(),
                value: "192.0.2.0/24".to_owned(),
                target: String::new(),
                no_resolve: false,
            },
        ])]);
        let resolver = DnsResolver::with_domain_sets(&config, &providers, None);
        assert_eq!(resolver.resolve("www.controlled.test", 443).await.unwrap()[0].ip(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)));
        assert_eq!(resolver.resolve("uncontrolled.test", 443).await.unwrap()[0].ip(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(regular_calls.await.unwrap(), 2);
        assert_eq!(policy_calls.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn dot_queries_validate_certificates_and_read_framed_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (test_root, server_config) = tls_fixture();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let worker = tokio::spawn(async move {
            let mut accepted = 0;
            let mut rejected = 0;
            for _ in 0..4 {
                let (tcp, _) = listener.accept().await.unwrap();
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut query = vec![0; usize::from(tls.read_u16().await.unwrap())];
                    tls.read_exact(&mut query).await.unwrap();
                    let response = answer(&query, 41);
                    tls.write_u16(response.len() as u16).await.unwrap();
                    tls.write_all(&response).await.unwrap();
                    tls.shutdown().await.unwrap();
                    accepted += 1;
                } else {
                    rejected += 1;
                }
            }
            (accepted, rejected)
        });
        let config: DnsConfig =
            serde_yaml::from_str(&format!("enable: true\nnameserver: [tls://{address}]\n"))
                .unwrap();
        // Even for localhost the system resolver must not replace a rejected TLS lookup.
        assert!(
            DnsResolver::new(&config)
                .resolve("localhost", 443)
                .await
                .is_err()
        );
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bootstrap_address = bootstrap.local_addr().unwrap();
        let bootstrap_worker = tokio::spawn(async move {
            for _ in 0..2 {
                let mut buffer = [0; 512];
                let (n, peer) = bootstrap.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[12..23], b"\x09localhost\x00");
                let mut response = answer(&buffer[..n], 0);
                if response[7] == 1 {
                    let end = response.len();
                    response[end - 4..].copy_from_slice(&[127, 0, 0, 1]);
                }
                bootstrap.send_to(&response, peer).await.unwrap();
            }
        });
        let mut bootstrap_config = config;
        bootstrap_config.nameserver = vec![format!("tls://localhost:{}", address.port())];
        bootstrap_config.default_nameserver = vec![bootstrap_address.to_string()];
        let mut dns = DnsResolver::new(&bootstrap_config);
        dns.tls_config = test_root;
        let result = dns.resolve("dot.example.test", 443).await.unwrap();
        assert_eq!(result, ["192.0.2.41:443".parse().unwrap()]);
        assert_eq!(worker.await.unwrap(), (2, 2));
        bootstrap_worker.await.unwrap();
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn doq_uses_zero_id_fin_and_reuses_connection() {
        let (test_root, mut tls) = tls_fixture();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let address = endpoint.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            for _ in 0..4 {
                let (mut send, mut receive) = conn.accept_bi().await.unwrap();
                let request = receive.read_to_end(512).await.unwrap();
                assert_eq!(&request[2..4], &[0, 0]);
                assert_eq!(
                    usize::from(u16::from_be_bytes([request[0], request[1]])),
                    request.len() - 2
                );
                let reply = answer(&request[2..], 42);
                send.write_all(&(reply.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&reply).await.unwrap();
                send.finish().unwrap();
                send.stopped().await.unwrap();
            }
        });
        let config: DnsConfig =
            serde_yaml::from_str(&format!("enable: true\nnameserver: [quic://{address}]\n"))
                .unwrap();
        let mut dns = DnsResolver::new(&config);
        dns.tls_config = test_root;
        for domain in ["a.example.test", "b.example.test"] {
            assert_eq!(
                dns.resolve(domain, 443).await.unwrap(),
                ["192.0.2.42:443".parse().unwrap()]
            );
        }
        worker.await.unwrap();
    }

    #[test]
    fn rejects_invalid_secure_ports_and_mismatched_dns_questions() {
        for server in [
            "tls://dns.example:65536",
            "tls://dns.example:0",
            "quic://dns.example:53",
            "quic://dns.example?tag=1",
        ] {
            assert!(parse_upstream(server).is_none(), "{server}");
        }
        assert!(parse_upstream("tls://[::1]:853").is_some());
        let a = build_dns_query("one.example", 1).unwrap();
        let mut response = answer(&a, 50);
        response[0] ^= 1;
        assert!(parse_dns_response(&response, &a).is_err());
        response[0] ^= 1;
        response[13] = b'x';
        assert!(parse_dns_response(&response, &a).is_err());
    }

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
