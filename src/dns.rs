use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket, lookup_host};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::config::{DnsConfig, RawRule};
use crate::outbound::tls::build_rustls_client_config;
use crate::route::Router;

pub(crate) mod domain_set;
#[cfg(windows)]
mod bound;
mod transport;
use domain_set::{DomainSet, GeoSite};
use transport::{DoqServer, SecureServer, query_doh, query_doq};

const DNS_TIMEOUT: Duration = Duration::from_secs(4);
const CACHE_TTL: Duration = Duration::from_secs(120);

const FAKE_TTL: u32 = 60;
const FAKE_LEASE: Duration = Duration::from_secs(FAKE_TTL as u64);
const MAX_PACKET: usize = u16::MAX as usize;

enum Upstream {
    Udp(SocketAddr),
    Doh(reqwest::Url),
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
    domain_to_ip: HashMap<Arc<str>, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, (Arc<str>, Instant)>,
    // One entry per address, even when an active domain is queried repeatedly.
    leases: BTreeSet<(Instant, Ipv4Addr)>,
    last_warning: Option<Instant>,
}

impl FakeIpPool {
    fn new(network: Ipv4Net) -> Self {
        Self {
            network,
            next_offset: 2,
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            leases: BTreeSet::new(),
            last_warning: None,
        }
    }

    fn touch(&mut self, ip: Ipv4Addr, now: Instant) -> Option<&str> {
        let (name, last) = self.ip_to_domain.get_mut(&ip)?;
        self.leases.remove(&(*last, ip));
        *last = now;
        self.leases.insert((now, ip));
        Some(name)
    }

    fn assign(&mut self, domain: &str) -> Option<Ipv4Addr> {
        self.assign_at(domain, Instant::now())
    }

    fn assign_at(&mut self, domain: &str, now: Instant) -> Option<Ipv4Addr> {
        if let Some(&ip) = self.domain_to_ip.get(domain) {
            self.touch(ip, now)?;
            return Some(ip);
        }
        // fake_range bounds the entire network to 198.18.0.0/15. Reserve
        // the network, gateway and broadcast addresses, including on /30.
        let base = u32::from(self.network.network());
        let ip = if self.next_offset < u32::from(self.network.broadcast()) - base {
            let ip = Ipv4Addr::from(base + self.next_offset);
            self.next_offset += 1;
            ip
        } else {
            let &(last, ip) = self.leases.first()?;
            // Reusing an unexpired address can route a cached connection to
            // another domain. Only evict after a full TTL of inactivity.
            if now.duration_since(last) < FAKE_LEASE {
                if self.last_warning.is_none_or(|t| now.duration_since(t) >= FAKE_LEASE) {
                    self.last_warning = Some(now);
                    eprintln!("[warn] Fake-IP pool {} exhausted: all leases active; returning SERVFAIL", self.network);
                }
                return None;
            }
            self.leases.remove(&(last, ip));
            let (old, _) = self.ip_to_domain.remove(&ip)?;
            self.domain_to_ip.remove(&old);
            ip
        };
        let name: Arc<str> = Arc::from(domain);
        self.ip_to_domain.insert(ip, (name.clone(), now));
        self.domain_to_ip.insert(name, ip);
        self.leases.insert((now, ip));
        Some(ip)
    }

    fn lookup(&mut self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = ip else { return None };
        self.touch(v4, Instant::now()).map(str::to_owned)
    }
}

pub struct DnsResolver {
    enabled: bool,
    listen: Option<SocketAddr>,
    system_resolver_fallback: bool,
    upstreams: Vec<Upstream>,
    policies: Vec<DnsPolicy>,
    bootstrap_servers: Vec<SocketAddr>,
    encrypted_required: bool,
    pub warnings: Vec<String>,
    cache: RwLock<HashMap<String, CacheEntry>>,
    fake_range: Option<Ipv4Net>,
    fake_ip: Option<Arc<RwLock<FakeIpPool>>>,
    fake_filters: Vec<String>,
    http_client: Option<reqwest::Client>,
    tls_config: Arc<rustls::ClientConfig>,
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn listener_addr(config: &DnsConfig) -> io::Result<Option<SocketAddr>> {
    let Some(value) = config.listen.as_deref().filter(|_| config.enable) else {
        return Ok(None);
    };
    let addr: SocketAddr = value
        .trim()
        .parse()
        .map_err(|_| invalid_input("dns.listen must be an IP and port"))?;
    if !addr.ip().to_canonical().is_loopback() {
        return Err(invalid_input(
            "dns.listen must bind to loopback (the DNS listener is unauthenticated)",
        ));
    }
    Ok(Some(addr))
}

fn fake_range(config: &DnsConfig) -> io::Result<Option<Ipv4Net>> {
    if !config.enable
        || !config
            .enhanced_mode
            .as_deref()
            .is_some_and(|mode| mode.eq_ignore_ascii_case("fake-ip"))
    {
        return Ok(None);
    }
    let net: Ipv4Net = config
        .fake_ip_range
        .as_deref()
        .unwrap_or("198.18.0.0/16")
        .parse()
        .map_err(|_| invalid_input("dns.fake-ip-range must be an IPv4 CIDR"))?;
    if net.prefix_len() > 30 {
        return Err(invalid_input(
            "dns.fake-ip-range must have an IPv4 prefix of /30 or shorter",
        ));
    }
    let reserved: Ipv4Net = "198.18.0.0/15".parse().unwrap();
    if !reserved.contains(&net.network()) || !reserved.contains(&net.broadcast()) {
        return Err(invalid_input(
            "dns.fake-ip-range must be within the reserved 198.18.0.0/15 block",
        ));
    }
    Ok(Some(net.trunc()))
}

pub fn validate_config(config: &DnsConfig) -> io::Result<()> {
    let listen = listener_addr(config)?;
    fake_range(config)?;
    if let Some(listen) = listen.filter(|addr| addr.port() != 0)
        && config
            .nameserver
            .iter()
            .chain(&config.fallback)
            .chain(&config.default_nameserver)
            .chain(
                config
                    .nameserver_policy
                    .values()
                    .flat_map(|servers| servers.as_slice()),
            )
            .filter_map(|s| parse_upstream(s))
            .any(|server| match server {
                Upstream::Udp(addr) => {
                    addr.port() == listen.port()
                        && addr.ip().to_canonical() == listen.ip().to_canonical()
                }
                _ => false,
            })
    {
        return Err(invalid_input("dns.listen cannot also be a DNS upstream"));
    }
    Ok(())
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
        let fake_range = fake_range(config).expect("validated dns configuration");
        let http_client = reqwest::Client::builder()
            .timeout(DNS_TIMEOUT)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok();

        Self {
            enabled: config.enable,
            listen: listener_addr(config).expect("validated dns configuration"),
            system_resolver_fallback: config.system_resolver_fallback.unwrap_or(true),
            upstreams,
            policies,
            bootstrap_servers,
            encrypted_required,
            warnings,
            cache: RwLock::new(HashMap::new()),
            fake_range,
            fake_ip: fake_range.map(|net| Arc::new(RwLock::new(FakeIpPool::new(net)))),
            fake_filters: config
                .fake_ip_filter
                .iter()
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect(),
            http_client,
            tls_config: Arc::new(build_rustls_client_config(false, &[])),
        }
    }

    pub fn reconfigure(
        &self,
        config: &DnsConfig,
        rule_sets: &HashMap<String, Vec<RawRule>>,
        base: Option<&Path>,
    ) -> io::Result<Self> {
        self.validate_reload(config)?;
        let mut next = Self::with_domain_sets(config, rule_sets, base);
        next.fake_ip.clone_from(&self.fake_ip);
        Ok(next)
    }

    pub(crate) fn validate_reload(&self, config: &DnsConfig) -> io::Result<()> {
        validate_config(config)?;
        if self.listen != listener_addr(config)? {
            return Err(invalid_input(
                "changing the bound DNS listener requires a restart",
            ));
        }
        // A resolver without a socket listener can still answer TUN DNS queries.
        // Old router snapshots may issue mappings even after a reload starts.
        if self.fake_range != fake_range(config)? {
            return Err(invalid_input(
                "changing active Fake-IP mode or range requires a restart",
            ));
        }
        Ok(())
    }

    pub fn lookup_fake_ip(&self, ip: IpAddr) -> Option<String> {
        self.fake_ip
            .as_ref()?
            .write()
            .ok()?
            .lookup(ip.to_canonical())
    }

    fn is_filtered(&self, name: &str) -> bool {
        self.fake_filters.iter().any(|pattern| {
            if let Some(suffix) = pattern
                .strip_prefix("*.")
                .or_else(|| pattern.strip_prefix("+."))
            {
                name == suffix || name.strip_suffix(suffix).is_some_and(|p| p.ends_with('.'))
            } else {
                pattern == "*" || pattern == name
            }
        })
    }

    // A matched policy owns the query, even if none of its upstreams is usable.
    fn servers_for(&self, name: &str) -> (&[Upstream], bool) {
        if !self.enabled {
            return (&[], self.system_resolver_fallback);
        }
        if let Some(policy) = self
            .policies
            .iter()
            .find(|policy| policy.matcher.matches(name))
        {
            return (&policy.upstreams, false);
        }
        (
            &self.upstreams,
            self.system_resolver_fallback && !self.encrypted_required,
        )
    }

    async fn exchange(&self, upstream: &Upstream, packet: &[u8]) -> io::Result<Vec<u8>> {
        let mut wire_query = packet.to_vec();
        let mut response = match upstream {
            Upstream::Udp(addr) => timed(exchange_udp(*addr, packet)).await?,
            Upstream::Doh(url) => {
                // No proxies or redirects can trigger additional hostname resolution.
                if !self.system_resolver_fallback
                    && url.host_str().is_some_and(|host| {
                        host.trim_matches(['[', ']']).parse::<IpAddr>().is_err()
                    })
                {
                    return Err(invalid_input(
                        "hostname DoH requires system DNS bootstrap; use an IP-literal HTTPS endpoint",
                    ));
                }
                let client = self
                    .http_client
                    .as_ref()
                    .ok_or_else(|| io::Error::other("DoH client initialization failed"))?;
                #[cfg(windows)]
                let bound=crate::egress::active();
                #[cfg(windows)]
                if bound {timed(bound::post(self,url,packet)).await?} else {timed(query_doh(client,url.as_str(),packet)).await?}
                #[cfg(not(windows))]
                timed(query_doh(client, url.as_str(), packet)).await?
            }
            Upstream::Dot(server) => {
                let addresses = timed(server.addresses(self)).await?;
                timed(server.query_dot(self, &addresses, packet)).await?
            }
            Upstream::Doq(server) => {
                wire_query[..2].fill(0);
                let connection = timed(server.connection(self)).await?;
                timed(query_doq(&connection, &wire_query)).await?
            }
            Upstream::System => {
                let q =
                    parse_question(packet).ok_or_else(|| invalid_input("invalid DNS question"))?;
                if q.name.is_empty() || !matches!(q.kind, 1 | 28) {
                    return Err(invalid_input(
                        "system DNS supports only A and AAAA questions",
                    ));
                }
                let addrs = self.lookup_system(&format!("{}.", q.name)).await?;
                let mut ips = Vec::new();
                for ip in addrs.into_iter().map(|addr| addr.ip().to_canonical()) {
                    if ip.is_ipv4() == (q.kind == 1) && !ips.contains(&ip) && ips.len() < 16 {
                        ips.push(ip);
                    }
                }
                return Ok(local_reply(packet, Some(&q), 0, &ips));
            }
        };
        if !response_matches(&wire_query, &response) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mismatched DNS upstream response",
            ));
        }
        response[..2].copy_from_slice(&packet[..2]);
        Ok(response)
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

        let (servers, allow_fallback) = self.servers_for(&key);
        let mut ips = Vec::new();
        let mut last_error = io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS returned no addresses for {host}"),
        );
        for upstream in servers {
            let result = if matches!(upstream, Upstream::System) {
                self.lookup_system(host)
                    .await
                    .map(|addrs| addrs.into_iter().map(|addr| addr.ip()).collect())
            } else {
                let a = build_dns_query(&key, 1)?;
                let aaaa = build_dns_query(&key, 28)?;
                self.query_pair(upstream, &a, &aaaa).await
            };
            match result {
                Ok(found) if !found.is_empty() => {
                    ips = found;
                    break;
                }
                Ok(_) => {}
                Err(error) => last_error = error,
            }
        }
        if ips.is_empty() && allow_fallback {
            ips.extend(
                self.lookup_system(host)
                    .await?
                    .into_iter()
                    .map(|addr| addr.ip()),
            );
        }
        if ips.is_empty() {
            return Err(last_error);
        }
        for ip in &mut ips {
            *ip = ip.to_canonical();
        }
        if let Ok(mut cache) = self.cache.write() {
            if cache.len() >= 4096 {
                cache.retain(|_, entry| entry.expires_at > Instant::now());
                if cache.len() >= 4096 {
                    cache.clear();
                }
            }
            cache.insert(
                key,
                CacheEntry {
                    ips: ips.clone(),
                    expires_at: Instant::now() + CACHE_TTL,
                },
            );
        }
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    async fn query_pair(
        &self,
        upstream: &Upstream,
        a: &[u8],
        aaaa: &[u8],
    ) -> io::Result<Vec<IpAddr>> {
        let (r4, r6) = match upstream {
            // Resolve the upstream once per pair, not once per address family.
            Upstream::Dot(server) => {
                let addresses = timed(server.addresses(self)).await?;
                tokio::join!(
                    timed(server.query_dot(self, &addresses, a)),
                    timed(server.query_dot(self, &addresses, aaaa))
                )
            }
            _ => tokio::join!(self.exchange(upstream, a), self.exchange(upstream, aaaa)),
        };
        collect_answers(r4, a, r6, aaaa)
    }

    async fn lookup_system(&self, host: &str) -> io::Result<Vec<SocketAddr>> {
        if !self.system_resolver_fallback {
            return Err(invalid_input("system DNS resolution is disabled"));
        }
        #[cfg(windows)]
        if crate::egress::active(){return timeout(DNS_TIMEOUT,crate::egress::resolve(host)).await?}
        let addrs = timeout(DNS_TIMEOUT, lookup_host((host, 0))).await??;
        Ok(addrs.collect())
    }

    async fn bootstrap(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if self.bootstrap_servers.is_empty() {
            return Ok(self
                .lookup_system(host)
                .await?
                .into_iter()
                .map(|addr| SocketAddr::new(addr.ip(), port))
                .collect());
        }
        for &server in &self.bootstrap_servers {
            let a = build_dns_query(host, 1)?;
            let aaaa = build_dns_query(host, 28)?;
            let (r4, r6) = tokio::join!(
                timed(exchange_udp(server, &a)),
                timed(exchange_udp(server, &aaaa))
            );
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

    async fn answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 12 || packet[2] & 0x80 != 0 {
            return None;
        }
        if packet[2] & 0x78 != 0 {
            return Some(local_reply(packet, None, 4, &[]));
        }
        let Some(q) = parse_question(packet) else {
            return Some(local_reply(packet, None, 1, &[]));
        };
        if q.class != 1 {
            return Some(local_reply(packet, Some(&q), 4, &[]));
        }
        // Synthesize only routable hostnames. AAAA, HTTPS/SVCB hints, and ANY
        // responses must not expose addresses outside the IPv4 Fake-IP mapping.
        if let Some(pool) = &self.fake_ip
            && !q.name.is_empty()
            && !self.is_filtered(&q.name)
            && crate::route::Target::new(&q.name, 1).is_ok_and(|t| t.ip().is_none())
        {
            match q.kind {
                1 => {
                    let ip = pool.write().ok().and_then(|mut pool| pool.assign(&q.name));
                    return Some(match ip {
                        Some(ip) => local_reply(packet, Some(&q), 0, &[IpAddr::V4(ip)]),
                        None => local_reply(packet, Some(&q), 2, &[]),
                    });
                }
                28 | 64 | 65 | 255 => return Some(local_reply(packet, Some(&q), 0, &[])),
                _ => {}
            }
        }
        let (servers, allow_fallback) = self.servers_for(&q.name);
        for upstream in servers {
            // Use an independent ID, restoring the client's ID before responding.
            let mut query = packet.to_vec();
            query[..2].copy_from_slice(&rand::random::<u16>().to_be_bytes());
            if let Ok(mut reply) = self.exchange(upstream, &query).await
                && reply[2] & 2 == 0
                && matches!(reply[3] & 15, 0 | 3)
            {
                reply[..2].copy_from_slice(&packet[..2]);
                return Some(reply);
            }
        }
        if allow_fallback && let Ok(reply) = self.exchange(&Upstream::System, packet).await {
            return Some(reply);
        }
        Some(local_reply(packet, Some(&q), 2, &[]))
    }
}

pub struct DnsListener {
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
}

impl DnsListener {
    pub async fn bind(config: &DnsConfig) -> io::Result<Option<Self>> {
        let Some(addr) = listener_addr(config)? else {
            return Ok(None);
        };
        // A dynamically allocated TCP port may already host an exclusive UDP service.
        let mut retries = if addr.port() == 0 { 8 } else { 0 };
        loop {
            let tcp = TcpListener::bind(addr).await?;
            match UdpSocket::bind(tcp.local_addr()?).await {
                Ok(udp) => return Ok(Some(Self { udp: Arc::new(udp), tcp })),
                Err(err) if retries > 0 && matches!(
                    err.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) => retries -= 1,
                Err(err) => return Err(err),
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    pub async fn serve(self, router: Arc<RwLock<Arc<Router>>>) -> io::Result<()> {
        let udp_slots = Arc::new(Semaphore::new(128));
        let tcp_slots = Arc::new(Semaphore::new(64));
        let mut tasks = JoinSet::new();
        let mut buf = vec![0; MAX_PACKET];
        loop {
            tokio::select! {
                received = self.udp.recv_from(&mut buf) => {
                    let (n, remote) = match received {
                        Ok(pair) => pair,
                        // Windows UDP sockets may surface an earlier ICMP port-unreachable.
                        Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                        Err(err) => return Err(err),
                    };
                    let Ok(permit) = udp_slots.clone().try_acquire_owned() else { continue; };
                    let (sock, router, packet) = (self.udp.clone(), router.clone(), buf[..n].to_vec());
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Some(reply) = listener_reply(&router, &packet).await {
                            // Use the classic UDP limit; clients can use TCP for larger responses.
                            let reply = if reply.len() > 512 {
                                let mut truncated = local_reply(&packet, parse_question(&packet).as_ref(), reply[3] & 15, &[]);
                                truncated[2] |= 2;
                                truncated
                            } else { reply };
                            let _ = sock.send_to(&reply, remote).await;
                        }
                    });
                }
                accepted = self.tcp.accept() => {
                    let (mut stream, _) = accepted?;
                    let Ok(permit) = tcp_slots.clone().try_acquire_owned() else { continue; };
                    let router = router.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        loop {
                            let Ok(Ok(packet)) = timeout(DNS_TIMEOUT, read_frame(&mut stream)).await else { break; };
                            let Some(reply) = listener_reply(&router, &packet).await else { break; };
                            if !matches!(timeout(DNS_TIMEOUT, write_frame(&mut stream, &reply)).await, Ok(Ok(()))) {
                                break;
                            }
                        }
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }
}

pub(crate) async fn listener_reply(router: &RwLock<Arc<Router>>, packet: &[u8]) -> Option<Vec<u8>> {
    let resolver = router.read().ok()?.outbounds().dns().clone();
    match timeout(Duration::from_secs(12), resolver.answer(packet)).await {
        Ok(reply) => reply,
        Err(_) => Some(local_reply(packet, parse_question(packet).as_ref(), 2, &[])),
    }
}

struct Question {
    name: String,
    kind: u16,
    class: u16,
    end: usize,
}

fn parse_question(packet: &[u8]) -> Option<Question> {
    if packet.get(4..6)? != [0, 1] {
        return None;
    }
    // The single question's name cannot legally point to a preceding DNS name.
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*packet.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || at + len > 266 {
            return None;
        }
        let label = packet.get(at..at + len)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_graphic() && *b != b'.' && *b != b'\\')
        {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        at += len;
    }
    let fields = packet.get(at..at + 4)?;
    Some(Question {
        name: labels.join(".").to_ascii_lowercase(),
        kind: u16::from_be_bytes([fields[0], fields[1]]),
        class: u16::from_be_bytes([fields[2], fields[3]]),
        end: at + 4,
    })
}

fn response_matches(query: &[u8], reply: &[u8]) -> bool {
    if reply.len() < 12 || query[..2] != reply[..2] || reply[2] & 0xf8 != 0x80 {
        return false;
    }
    match (parse_question(query), parse_question(reply)) {
        (Some(a), Some(b)) => (a.name, a.kind, a.class) == (b.name, b.kind, b.class),
        _ => false,
    }
}

fn local_reply(query: &[u8], q: Option<&Question>, rcode: u8, ips: &[IpAddr]) -> Vec<u8> {
    let mut reply = vec![0; 12];
    reply[..2].copy_from_slice(&query[..2]);
    reply[2] = 0x80 | (query[2] & 0x79); // QR plus original opcode and RD
    reply[3] = 0x80 | (query[3] & 0x10) | rcode; // RA and original CD
    if let Some(q) = q {
        reply[5] = 1;
        reply.extend_from_slice(&query[12..q.end]);
        reply[7] = ips.len() as u8;
        for ip in ips {
            reply.extend_from_slice(&[0xc0, 0x0c]);
            reply.extend_from_slice(&q.kind.to_be_bytes());
            reply.extend_from_slice(&1u16.to_be_bytes());
            reply.extend_from_slice(&FAKE_TTL.to_be_bytes());
            match ip {
                IpAddr::V4(ip) => {
                    reply.extend_from_slice(&4u16.to_be_bytes());
                    reply.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    reply.extend_from_slice(&16u16.to_be_bytes());
                    reply.extend_from_slice(&ip.octets());
                }
            }
        }
    }
    reply
}

pub(crate) async fn read_frame(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<Vec<u8>> {
    let len = stream.read_u16().await?;
    let mut packet = vec![0; usize::from(len)];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

pub(crate) async fn write_frame(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    packet: &[u8],
) -> io::Result<()> {
    let len = u16::try_from(packet.len()).map_err(io::Error::other)?;
    stream.write_u16(len).await?;
    stream.write_all(packet).await
}

async fn query_tcp(server: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    timeout(DNS_TIMEOUT, async {
        let mut stream = crate::egress::tcp(server).await?;
        write_frame(&mut stream, packet).await?;
        read_frame(&mut stream).await
    })
    .await?
}

async fn exchange_udp(server: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    let reply = query_udp(server, packet).await?;
    if response_matches(packet, &reply) && reply[2] & 2 != 0 {
        query_tcp(server, packet).await
    } else {
        Ok(reply)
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
        return Some(Upstream::Doh(url));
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
    crate::egress::bind(&socket,server)?;
    socket.connect(server).await?;
    timeout(DNS_TIMEOUT, socket.send(query))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP send timeout"))??;
    let mut buf = vec![0u8; MAX_PACKET];
    let n = timeout(DNS_TIMEOUT, socket.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS UDP recv timeout"))??;
    buf.truncate(n);
    Ok(buf)
}

fn build_dns_query(domain: &str, qtype: u16) -> io::Result<Vec<u8>> {
    if domain.trim_end_matches('.').len() > 253 {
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
    let question = parse_question(query).ok_or_else(invalid)?;
    if !response_matches(query, packet) || packet[2] & 2 != 0 {
        return Err(invalid());
    }
    let question_end = parse_question(packet).ok_or_else(invalid)?.end;
    let qtype = question.kind;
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
        let providers = HashMap::from([(
            "test".to_owned(),
            vec![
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
            ],
        )]);
        let resolver = DnsResolver::with_domain_sets(&config, &providers, None);
        assert_eq!(
            resolver.resolve("www.controlled.test", 443).await.unwrap()[0].ip(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))
        );
        assert_eq!(
            resolver.resolve("uncontrolled.test", 443).await.unwrap()[0].ip(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
        );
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
    fn fake_pool_recycles_only_idle_leases() {
        let mut pool = FakeIpPool::new("198.18.0.0/29".parse().unwrap());
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let first = pool.assign_at("first.test", start).unwrap();
        let second = pool.assign_at("second.test", start).unwrap();
        for host in ["3.test", "4.test", "5.test"] {
            pool.assign_at(host, start).unwrap();
        }
        assert_eq!(pool.assign_at("new.test", later), None);
        assert_eq!(pool.assign_at("first.test", later), Some(first));
        assert_eq!(pool.assign_at("new.test", start + FAKE_LEASE), Some(second));
        assert!(!pool.domain_to_ip.contains_key("second.test"));
        assert_eq!(&*pool.ip_to_domain[&second].0, "new.test");
        assert_eq!(pool.domain_to_ip["first.test"], first);
        assert_eq!(pool.leases.len(), 5);
    }

    #[test]
    fn large_fake_pool_and_expiry() {
        let start = Instant::now();
        for (prefix, capacity) in [(16, 65533), (15, 131069)] {
            let mut pool = FakeIpPool::new(format!("198.18.0.0/{prefix}").parse().unwrap());
            for n in 0..capacity {
                pool.assign_at(&format!("d{n}.test"), start).unwrap();
            }
            assert!(pool.assign_at("overflow.test", start).is_none());
            assert!(pool.assign_at("new.test", start + FAKE_LEASE).is_some());
            assert_eq!(pool.leases.len(), capacity);
            assert_eq!(pool.ip_to_domain.len(), capacity);
            assert_eq!(pool.domain_to_ip.len(), capacity);
        }
    }

    #[test]
    fn exhausted_fake_pool_never_recycles_live_addresses() {
        let mut pool = FakeIpPool::new("198.18.0.0/30".parse().unwrap());
        let ip = pool.assign("first.test").unwrap();
        assert_eq!(ip, Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(pool.assign("second.test"), None);
        assert_eq!(pool.assign("first.test"), Some(ip));
        assert_eq!(pool.lookup(IpAddr::V4(ip)).as_deref(), Some("first.test"));
    }

    #[tokio::test]
    async fn system_fallback_can_be_disabled_even_without_custom_dns() {
        let cfg = DnsConfig {
            system_resolver_fallback: Some(false),
            ..Default::default()
        };
        let dns = DnsResolver::new(&cfg);
        assert!(dns.resolve("localhost", 443).await.is_err());
        assert_eq!(
            dns.resolve("127.0.0.1", 443).await.unwrap(),
            vec!["127.0.0.1:443".parse().unwrap()]
        );
        let dns = DnsResolver::new(&DnsConfig::default());
        assert!(!dns.resolve("localhost", 443).await.unwrap().is_empty());
    }

    #[test]
    fn mismatched_responses_are_rejected() {
        let query = build_dns_query("one.test", 1).unwrap();
        let mut reply = local_reply(&query, parse_question(&query).as_ref(), 0, &[]);
        assert!(response_matches(&query, &reply));
        reply[0] ^= 1;
        assert!(!response_matches(&query, &reply));
        reply[0] ^= 1;
        reply[13] = b'x';
        assert!(!response_matches(&query, &reply));
    }

    #[test]
    fn dns_query_packet_format() {
        let packet = build_dns_query("example.com", 1).unwrap();
        assert!(packet.len() > 12);
        assert_eq!(&packet[4..6], &[0, 1]);
    }
    #[tokio::test]
    async fn fake_ip_any_returns_only_the_question() {
        let config: DnsConfig = serde_yaml::from_str(
            "enable: true\nenhanced-mode: fake-ip\nsystem-resolver-fallback: false\n",
        )
        .unwrap();
        let dns = DnsResolver::new(&config);
        let query = build_dns_query("fake.test", 255).unwrap();
        let reply = dns.answer(&query).await.unwrap();
        assert!(response_matches(&query, &reply));
        assert_eq!(reply[3] & 15, 0); // NOERROR
        assert_eq!(&reply[6..12], &[0; 6]); // no resource records
        assert_eq!(&reply[12..], &query[12..]);
    }

    #[tokio::test]
    async fn live_fake_ip_reload_preserves_mapping_and_updates_policy() {
        let (upstream, calls) = udp_fixture(55).await;
        let mut config: DnsConfig = serde_yaml::from_str(&format!(
            "enable: true\nlisten: '127.0.0.1:0'\nenhanced-mode: fake-ip\nsystem-resolver-fallback: false\nnameserver-policy:\n  'rule-set:filtered': '{upstream}'\n"
        )).unwrap();
        let query = build_dns_query("fake.test", 1).unwrap();
        let dns = DnsResolver::new(&config);
        let ips = parse_dns_response(&dns.answer(&query).await.unwrap(), &query).unwrap();
        assert_eq!(ips, [IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))]);
        for kind in [28, 64, 65] {
            let query = build_dns_query("FAKE.test.", kind).unwrap();
            let reply = dns.answer(&query).await.unwrap();
            assert!(parse_dns_response(&reply, &query).unwrap().is_empty());
        }
        config.fake_ip_filter.push("*.test".to_owned());
        let providers = HashMap::from([(
            "filtered".to_owned(),
            vec![RawRule::Structured {
                kind: "DOMAIN".to_owned(),
                value: "fake.test".to_owned(),
                target: String::new(),
                no_resolve: false,
            }],
        )]);
        let next = dns.reconfigure(&config, &providers, None).unwrap();
        assert_eq!(next.lookup_fake_ip(ips[0]).as_deref(), Some("fake.test"));
        let reply = next.answer(&query).await.unwrap();
        assert_eq!(
            parse_dns_response(&reply, &query).unwrap(),
            [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]
        );
        assert_eq!(calls.await.unwrap(), 1);
        config.fake_ip_range = Some("198.19.0.0/16".to_owned());
        assert!(next.reconfigure(&config, &providers, None).is_err());
    }

    #[tokio::test]
    async fn strict_dns_blocks_explicit_system_upstream_and_hostname_bootstrap() {
        let config: DnsConfig = serde_yaml::from_str(
            "enable: true\nsystem-resolver-fallback: false\nnameserver: [system]\n",
        )
        .unwrap();
        let dns = DnsResolver::new(&config);
        assert!(dns.bootstrap("localhost", 853).await.is_err());
        assert!(dns.resolve("localhost", 443).await.is_err());
        let reply = dns
            .answer(&build_dns_query("localhost", 1).unwrap())
            .await
            .unwrap();
        assert_eq!(reply[3] & 15, 2);
    }

    #[test]
    fn fake_ip_reload_requires_restart_without_a_socket_listener() {
        let config: DnsConfig =
            serde_yaml::from_str("enable: true\nenhanced-mode: fake-ip\n").unwrap();
        let dns = DnsResolver::new(&config);
        assert!(dns.listen.is_none());
        let mut next = config;
        next.fake_ip_range = Some("198.18.42.1/16".to_owned());
        let replacement = dns.reconfigure(&next, &HashMap::new(), None).unwrap();
        assert!(Arc::ptr_eq(
            dns.fake_ip.as_ref().unwrap(),
            replacement.fake_ip.as_ref().unwrap()
        ));

        for config in [
            "enable: true\nenhanced-mode: fake-ip\nfake-ip-range: 198.19.0.0/16\n",
            "enable: true\nenhanced-mode: redir-host\n",
        ] {
            let next = serde_yaml::from_str(config).unwrap();
            let error = dns.reconfigure(&next, &HashMap::new(), None).err().unwrap();
            assert!(error.to_string().contains("requires a restart"));
        }
    }
}
