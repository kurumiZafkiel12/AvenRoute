mod anytls;
pub mod direct;
pub mod grpc;
pub mod http;
mod mux;
pub mod hysteria2;
pub mod reality;
pub mod shadowsocks;
pub mod socks5;
pub mod tls;
mod transport;
pub mod trojan;
pub mod tuic;
pub mod udp;
mod vision;
pub mod vless;
pub mod vmess;
pub mod wireguard;
mod xhttp;

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::config::{ProxyConfig, ProxyGroupConfig};
use crate::dns::DnsResolver;
use crate::outbound::tls::BoxStream;
use crate::route::Target;

use transport::Transport;

const MAX_GROUP_DEPTH: usize = 16;

#[derive(Clone)]
enum OutboundEntry {
    Direct,
    Reject,
    Proxy(ProxyConfig),
    Unsupported { kind: String },
    Group(Arc<ProxyGroupState>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupKind {
    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "select" => Self::Select,
            "url-test" => Self::UrlTest,
            "fallback" => Self::Fallback,
            "load-balance" => Self::LoadBalance,
            _ => Self::Select,
        }
    }

    fn clash_type(self) -> &'static str {
        match self {
            Self::Select => "Selector",
            Self::UrlTest => "URLTest",
            Self::Fallback => "Fallback",
            Self::LoadBalance => "LoadBalance",
        }
    }
}

struct ProxyGroupState {
    kind: GroupKind,
    members: Vec<String>,
    selected: RwLock<String>,
    test_url: String,
    interval: Duration,
    rr_counter: AtomicUsize,
}

pub struct OutboundManager {
    entries: HashMap<String, OutboundEntry>,
    group_order: Vec<String>,
    vmess_mux: HashMap<String, mux::Client>,
    anytls_clients: HashMap<String, Arc<anytls::Client>>,
    delays: RwLock<HashMap<String, u16>>,
    dns: Arc<DnsResolver>,
    blocked_local_ports: Vec<u16>,
    pub warnings: Vec<String>,
}

impl OutboundManager {
    pub fn new(
        proxies: Vec<ProxyConfig>,
        proxy_sets: &HashMap<String, Vec<ProxyConfig>>,
        groups: Vec<ProxyGroupConfig>,
        dns: Arc<DnsResolver>,
        blocked_local_ports: Vec<u16>,
    ) -> Self {
        let mut entries: HashMap<String, OutboundEntry> = HashMap::new();
        let mut warnings = Vec::new();

        entries.insert("DIRECT".to_owned(), OutboundEntry::Direct);
        entries.insert("REJECT".to_owned(), OutboundEntry::Reject);
        entries.insert("PASS".to_owned(), OutboundEntry::Direct);

        let mut register_proxy = |proxy: ProxyConfig| {
            let ptype = proxy.proxy_type.trim().to_ascii_lowercase();
            let supported = matches!(
                ptype.as_str(),
                "socks5"
                    | "socks"
                    | "http"
                    | "https"
                    | "ss"
                    | "shadowsocks"
                    | "trojan"
                    | "vless"
                    | "anytls"
                    | "vmess"
                    | "hysteria2"
                    | "hy2"
                    | "tuic"
                    | "wireguard"
                    | "wg"
            );
            if supported {
                if proxy.mux && ptype != "vmess" {
                    warnings.push(format!("proxy `{}` uses mux, which is only supported by VMess", proxy.name));
                }
                if proxy.client_fingerprint.as_deref().is_some_and(|value| {
                    !matches!(value.trim(), "" | "auto" | "native")
                }) && !(matches!(ptype.as_str(), "vless" | "anytls")
                    && proxy.reality_opts.as_ref().and_then(|options| options.public_key.as_ref()).is_some())
                {
                    warnings.push(format!("proxy `{}` uses client-fingerprint, which currently requires REALITY", proxy.name));
                }
                entries.insert(proxy.name.clone(), OutboundEntry::Proxy(proxy));
            } else {
                warnings.push(format!(
                    "proxy `{}` uses unsupported protocol `{}`; kept as placeholder",
                    proxy.name, proxy.proxy_type
                ));
                entries.insert(
                    proxy.name.clone(),
                    OutboundEntry::Unsupported {
                        kind: proxy.proxy_type,
                    },
                );
            }
        };

        for proxy in proxies {
            register_proxy(proxy);
        }
        for set in proxy_sets.values() {
            for proxy in set {
                register_proxy(proxy.clone());
            }
        }

        let mut group_order = Vec::new();
        for group in groups {
            group_order.push(group.name.clone());
            let mut members = group.proxies.clone();
            for provider_name in &group.use_providers {
                if let Some(provider_proxies) = proxy_sets.get(provider_name) {
                    for p in provider_proxies {
                        if !members.contains(&p.name) {
                            members.push(p.name.clone());
                        }
                    }
                } else {
                    warnings.push(format!(
                        "proxy-group `{}` references unknown proxy-provider `{provider_name}`",
                        group.name
                    ));
                }
            }
            if members.is_empty() {
                warnings.push(format!(
                    "proxy-group `{}` has no valid proxies; marked unavailable (will not fall back to DIRECT)",
                    group.name
                ));
            }
            let initial = members.first().cloned().unwrap_or_default();
            let state = Arc::new(ProxyGroupState {
                kind: GroupKind::parse(&group.group_type),
                members,
                selected: RwLock::new(initial),
                test_url: group
                    .url
                    .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_owned()),
                interval: Duration::from_secs(group.interval.unwrap_or(300).max(30)),
                rr_counter: AtomicUsize::new(0),
            });
            entries.insert(group.name.clone(), OutboundEntry::Group(state));
        }

        let anytls_clients = entries
            .iter()
            .filter_map(|(name, entry)| match entry {
                OutboundEntry::Proxy(cfg)
                    if cfg.proxy_type.trim().eq_ignore_ascii_case("anytls") =>
                {
                    Some((name.clone(), Arc::new(anytls::Client::new())))
                }
                _ => None,
            })
            .collect();

        let vmess_mux = entries
            .iter()
            .filter_map(|(name, entry)| match entry {
                OutboundEntry::Proxy(cfg)
                    if cfg.mux && cfg.proxy_type.trim().eq_ignore_ascii_case("vmess") =>
                {
                    Some((name.clone(), mux::Client::default()))
                }
                _ => None,
            })
            .collect();

        Self {
            vmess_mux,
            entries,
            group_order,
            anytls_clients,
            delays: RwLock::new(HashMap::new()),
            dns,
            blocked_local_ports,
            warnings,
        }
    }

    pub fn dns(&self) -> &Arc<DnsResolver> {
        &self.dns
    }

    pub fn resolve_leaf_name(&self, name: &str) -> String {
        let mut current = name.to_owned();
        let mut visited = HashSet::new();
        for _ in 0..MAX_GROUP_DEPTH {
            if !visited.insert(current.clone()) {
                return "REJECT".to_owned();
            }
            match self.lookup_entry(&current) {
                Some(OutboundEntry::Group(group)) => {
                    if group.members.is_empty() {
                        return "REJECT".to_owned();
                    }
                    current = match group.kind {
                        GroupKind::LoadBalance => {
                            let idx = group.rr_counter.fetch_add(1, Ordering::Relaxed)
                                % group.members.len();
                            group.members[idx].clone()
                        }
                        _ => group
                            .selected
                            .read()
                            .ok()
                            .filter(|s| !s.is_empty())
                            .map(|s| s.clone())
                            .unwrap_or_else(|| group.members[0].clone()),
                    };
                }
                _ => return current,
            }
        }
        "REJECT".to_owned()
    }

    #[allow(dead_code)]
    pub fn is_direct(&self, name: &str) -> bool {
        let leaf = self.resolve_leaf_name(name);
        leaf.eq_ignore_ascii_case("DIRECT") || leaf.eq_ignore_ascii_case("PASS")
    }

    pub fn is_reject(&self, name: &str) -> bool {
        let leaf = self.resolve_leaf_name(name);
        leaf.eq_ignore_ascii_case("REJECT")
    }

    fn lookup_entry(&self, name: &str) -> Option<&OutboundEntry> {
        self.entries.get(name).or_else(|| {
            if name.eq_ignore_ascii_case("DIRECT") {
                self.entries.get("DIRECT")
            } else if name.eq_ignore_ascii_case("REJECT") {
                self.entries.get("REJECT")
            } else {
                None
            }
        })
    }

    pub async fn exchange_udp(
        &self,
        name: &str,
        target: &Target,
        payload: &[u8],
    ) -> io::Result<Option<Vec<u8>>> {
        let leaf_name = self.resolve_leaf_name(name);
        let entry = self.lookup_entry(&leaf_name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown outbound target `{leaf_name}`"),
            )
        })?;
        match entry {
            OutboundEntry::Direct => Ok(None), // Caller performs direct UDP relay
            OutboundEntry::Reject => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "rejected by routing rules",
            )),
            OutboundEntry::Proxy(cfg) if self.anytls_clients.contains_key(&cfg.name) => {
                if cfg.udp == Some(false) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "AnyTLS UDP disabled",
                    ));
                }
                let stream = self.connect_anytls(cfg, anytls::UDP_ADDRESS, 0).await?;
                let reply = anytls::exchange_udp(stream, target, payload).await?;
                Ok(Some(reply))
            }
            OutboundEntry::Proxy(cfg) => {
                let reply = udp::exchange_udp_via_proxy(cfg, target, payload, &self.dns).await?;
                Ok(Some(reply))
            }
            OutboundEntry::Unsupported { kind } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("UDP unsupported for `{kind}`"),
            )),
            OutboundEntry::Group(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy group cycle",
            )),
        }
    }

    async fn dial_transport(&self, cfg: &ProxyConfig, depth: usize) -> io::Result<BoxStream> {
        if let Some(dialer) = cfg.dialer_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
            if depth >= MAX_GROUP_DEPTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "dialer-proxy chain depth exceeded",
                ));
            }
            let hop_target = Target::new(&cfg.server, cfg.port)?;
            return Box::pin(self.connect_with_depth(dialer, &hop_target, depth + 1)).await;
        }
        let tcp = tls::connect_tcp(&cfg.server, cfg.port, &self.dns).await?;
        Ok(Box::new(tcp))
    }

    pub async fn connect(&self, name: &str, target: &Target) -> io::Result<BoxStream> {
        self.connect_with_depth(name, target, 0).await
    }

    async fn connect_with_depth(
        &self,
        name: &str,
        target: &Target,
        depth: usize,
    ) -> io::Result<BoxStream> {
        let leaf_name = self.resolve_leaf_name(name);
        let entry = self.lookup_entry(&leaf_name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown outbound target `{leaf_name}`"),
            )
        })?;

        match entry {
            OutboundEntry::Direct => {
                direct::connect_direct(target, &self.dns, &self.blocked_local_ports).await
            }
            OutboundEntry::Reject => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "rejected by routing rules",
            )),
            OutboundEntry::Unsupported { kind } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("outbound `{leaf_name}` uses unsupported protocol `{kind}`"),
            )),
            OutboundEntry::Proxy(cfg) => self.connect_proxy(cfg, target, depth).await,
            OutboundEntry::Group(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("proxy group cycle detected at `{leaf_name}`"),
            )),
        }
    }

    async fn connect_anytls(
        &self,
        cfg: &ProxyConfig,
        address: &[u8],
        depth: usize,
    ) -> io::Result<BoxStream> {
        let password = cfg
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "AnyTLS proxy missing `password`"))?;
        if cfg.tls == Some(false)
            || cfg.network.as_deref().is_some_and(|n| !n.eq_ignore_ascii_case("tcp"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS requires TLS over TCP",
            ));
        }
        let client = &self.anytls_clients[&cfg.name];
        if let Some(stream) = client.reuse(address) {
            return Ok(stream);
        }
        let sni = cfg.sni.as_deref().filter(|name| !name.is_empty()).unwrap_or(&cfg.server);
        let stream = timeout(Duration::from_secs(10), async {
            let base = self.dial_transport(cfg, depth).await?;
            if let Some(opts) = &cfg.reality_opts {
                let key = opts.public_key.as_deref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "AnyTLS REALITY requires a public key")
                })?;
                reality::connect_reality(base, sni, key, opts.short_id.as_deref(), &cfg.alpn, cfg.client_fingerprint.as_deref()).await
            } else {
                tls::wrap_tls(base, sni, cfg.skip_cert_verify, &cfg.alpn).await
            }
        })
        .await??;
        client.start(stream, password, address).await
    }

    async fn connect_proxy(
        &self,
        cfg: &ProxyConfig,
        target: &Target,
        depth: usize,
    ) -> io::Result<BoxStream> {
        let ptype = cfg.proxy_type.trim().to_ascii_lowercase();
        match ptype.as_str() {
            "socks5" | "socks" => {
                socks5::connect_socks5(
                    &cfg.server,
                    cfg.port,
                    cfg.username.as_deref(),
                    cfg.password.as_deref(),
                    target,
                    &self.dns,
                )
                .await
            }
            "http" | "https" => {
                let use_tls = cfg.tls.unwrap_or(ptype == "https");
                http::connect_http(
                    &cfg.server,
                    cfg.port,
                    cfg.username.as_deref(),
                    cfg.password.as_deref(),
                    use_tls,
                    cfg.sni.as_deref(),
                    cfg.skip_cert_verify,
                    target,
                    &self.dns,
                )
                .await
            }
            "ss" | "shadowsocks" => {
                let cipher = cfg.cipher.as_deref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "SS proxy missing `cipher`")
                })?;
                let password = cfg.password.as_deref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "SS proxy missing `password`")
                })?;
                let base = self.dial_transport(cfg, depth).await?;
                shadowsocks::connect_shadowsocks_over(base, cipher, password, target).await
            }
            "trojan" => {
                let password = cfg.password.as_deref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Trojan proxy missing `password`",
                    )
                })?;
                let transport = Transport::from_proxy(cfg)?;
                let base = self.dial_transport(cfg, depth).await?;
                trojan::connect_trojan_over(
                    base,
                    &cfg.server,
                    password,
                    cfg.sni.as_deref(),
                    cfg.skip_cert_verify,
                    &cfg.alpn,
                    transport,
                    target,
                )
                .await
            }
            "anytls" => {
                let mut address = Vec::new();
                socks5::encode_socks_addr(&mut address, target)?;
                self.connect_anytls(cfg, &address, depth).await
            }
            "vless" => {
                let transport = Transport::from_proxy(cfg)?;
                let mut vision = false;
                if let Some(flow) = cfg
                    .flow
                    .as_deref()
                    .map(str::trim)
                    .filter(|flow| !flow.is_empty())
                {
                    vision = flow == vision::FLOW
                        && matches!(transport, Transport::Tcp)
                        && cfg
                            .reality_opts
                            .as_ref()
                            .and_then(|r| r.public_key.as_deref())
                            .is_some();
                    if !vision {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            format!("unsupported VLESS flow `{flow}` for this transport"),
                        ));
                    }
                }
                let uuid = cfg.uuid.as_deref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "VLESS proxy missing `uuid`")
                })?;
                let base = self.dial_transport(cfg, depth).await?;
                vless::connect_vless_over(
                    base,
                    &cfg.server,
                    uuid,
                    cfg.tls.unwrap_or(false),
                    cfg.sni.as_deref(),
                    cfg.skip_cert_verify,
                    &cfg.alpn,
                    transport,
                    cfg.reality_opts.as_ref(),
                    vision,
                    cfg.client_fingerprint.as_deref(),
                    target,
                )
                .await
            }
            "vmess" => match self.vmess_mux.get(&cfg.name) {
                Some(client) => client.connect(cfg, target, &self.dns).await,
                None => vmess::connect_vmess(cfg, target, &self.dns).await,
            },
            "hysteria2" | "hy2" => {
                let password = cfg.password.as_deref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Hysteria2 proxy missing `password`",
                    )
                })?;
                hysteria2::connect_hysteria2(
                    &cfg.server,
                    cfg.port,
                    cfg.ports.as_deref(),
                    password,
                    cfg.sni.as_deref(),
                    cfg.skip_cert_verify,
                    &cfg.alpn,
                    target,
                    &self.dns,
                )
                .await
            }
            "tuic" => {
                let uuid = cfg.uuid.as_deref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "TUIC proxy missing `uuid`")
                })?;
                let password = cfg.password.as_deref().unwrap_or_default();
                tuic::connect_tuic(
                    &cfg.server,
                    cfg.port,
                    uuid,
                    password,
                    cfg.sni.as_deref(),
                    cfg.skip_cert_verify,
                    &cfg.alpn,
                    target,
                    &self.dns,
                )
                .await
            }
            "wireguard" | "wg" => {
                let private_key = cfg.private_key.as_deref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "WireGuard proxy missing `private-key`",
                    )
                })?;
                let public_key = cfg.public_key.as_deref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "WireGuard proxy missing `public-key`",
                    )
                })?;
                wireguard::connect_wireguard(
                    &cfg.server,
                    cfg.port,
                    private_key,
                    public_key,
                    cfg.pre_shared_key.as_deref(),
                    cfg.ip.as_deref(),
                    cfg.mtu,
                    cfg.reserved.as_deref(),
                    target,
                    &self.dns,
                )
                .await
            }
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported proxy type `{other}`"),
            )),
        }
    }

    pub fn select_proxy(&self, group_name: &str, member_name: &str) -> io::Result<()> {
        let Some(OutboundEntry::Group(group)) = self.entries.get(group_name) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("proxy group `{group_name}` not found"),
            ));
        };
        if !group.members.iter().any(|m| m == member_name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`{member_name}` is not a member of `{group_name}`"),
            ));
        }
        if let Ok(mut selected) = group.selected.write() {
            *selected = member_name.to_owned();
        }
        Ok(())
    }

    pub async fn test_delay(&self, name: &str, url: &str, timeout_ms: u64) -> io::Result<u16> {
        let (use_tls, host, port, path) = parse_http_url(url)?;
        let target = Target::new(&host, port)?;
        let deadline = Duration::from_millis(timeout_ms.clamp(200, 15_000));
        let start = Instant::now();

        let probe = async {
            let mut stream = self.connect(name, &target).await?;
            if use_tls {
                stream = tls::wrap_tls(stream, &host, false, &[]).await?;
            }

            let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
                host.clone()
            } else {
                format!("{host}:{port}")
            };
            let req = format!(
                "HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: AvenRoute/{}\r\nConnection: close\r\n\r\n",
                env!("CARGO_PKG_VERSION")
            );
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            let mut buf = [0u8; 256];
            let mut used = 0;
            loop {
                if used == buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "probe status line too long",
                    ));
                }
                let n = stream.read(&mut buf[used..]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete probe status line",
                    ));
                }
                used += n;
                if let Some(end) = buf[..used].windows(2).position(|bytes| bytes == b"\r\n") {
                    validate_http_probe_status(&buf[..end])?;
                    break;
                }
            }
            Ok(())
        };

        timeout(deadline, probe)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "delay test timeout"))??;

        let elapsed = start.elapsed().as_millis().min(u128::from(u16::MAX)) as u16;
        if let Ok(mut delays) = self.delays.write() {
            delays.insert(name.to_owned(), elapsed);
        }
        Ok(elapsed)
    }

    pub async fn refresh_auto_groups(&self) {
        let auto_groups: Vec<(String, Arc<ProxyGroupState>)> = self
            .entries
            .iter()
            .filter_map(|(name, entry)| match entry {
                OutboundEntry::Group(state)
                    if matches!(state.kind, GroupKind::UrlTest | GroupKind::Fallback) =>
                {
                    Some((name.clone(), Arc::clone(state)))
                }
                _ => None,
            })
            .collect();

        for (_group_name, group) in auto_groups {
            let mut best: Option<(String, u16)> = None;
            for member in &group.members {
                if let Ok(delay) = self.test_delay(member, &group.test_url, 4000).await {
                    match group.kind {
                        GroupKind::Fallback => {
                            best = Some((member.clone(), delay));
                            break;
                        }
                        GroupKind::UrlTest => {
                            if best.as_ref().is_none_or(|(_, d)| delay < *d) {
                                best = Some((member.clone(), delay));
                            }
                        }
                        _ => {}
                    }
                }
            }
            if let Some((winner, _)) = best
                && let Ok(mut sel) = group.selected.write()
            {
                *sel = winner;
            }
        }
    }

    pub fn auto_check_interval(&self) -> Option<Duration> {
        self.entries
            .values()
            .filter_map(|entry| match entry {
                OutboundEntry::Group(state)
                    if matches!(state.kind, GroupKind::UrlTest | GroupKind::Fallback) =>
                {
                    Some(state.interval)
                }
                _ => None,
            })
            .min()
    }

    pub fn snapshot_proxies(&self) -> Value {
        let delays = self.delays.read().ok();
        let mut map = Map::new();
        for (name, entry) in &self.entries {
            let delay_history = delays
                .as_ref()
                .and_then(|d| d.get(name))
                .map(|&ms| vec![json!({ "delay": ms })])
                .unwrap_or_default();

            let obj = match entry {
                OutboundEntry::Direct => json!({
                    "name": name,
                    "type": "Direct",
                    "udp": true,
                    "history": delay_history,
                }),
                OutboundEntry::Reject => json!({
                    "name": name,
                    "type": "Reject",
                    "udp": true,
                    "history": delay_history,
                }),
                OutboundEntry::Unsupported { kind } => json!({
                    "name": name,
                    "type": format!("Unsupported({kind})"),
                    "udp": false,
                    "history": delay_history,
                }),
                OutboundEntry::Proxy(cfg) => json!({
                    "name": name,
                    "type": cfg.proxy_type,
                    "udp": cfg.udp.unwrap_or(false),
                    "history": delay_history,
                }),
                OutboundEntry::Group(state) => {
                    let now = state.selected.read().map(|s| s.clone()).unwrap_or_default();
                    json!({
                        "name": name,
                        "type": state.kind.clash_type(),
                        "now": now,
                        "all": state.members,
                        "udp": true,
                        "history": delay_history,
                    })
                }
            };
            map.insert(name.clone(), obj);
        }
        json!({ "proxies": map, "groupOrder": self.group_order })
    }

    pub fn snapshot_proxy(&self, name: &str) -> Option<Value> {
        let all = self.snapshot_proxies();
        all.get("proxies")?.get(name).cloned()
    }
}

fn validate_http_probe_status(raw: &[u8]) -> io::Result<u16> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "non-HTTP binary response from probe target",
        )
    })?;
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-HTTP response from probe target",
        ));
    }
    let code: u16 = code_str.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid HTTP status `{code_str}`"),
        )
    })?;
    if !(200..400).contains(&code) {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("unexpected HTTP status {code}"),
        ));
    }
    Ok(code)
}

fn parse_http_url(url: &str) -> io::Result<(bool, String, u16, String)> {
    let trimmed = url.trim();
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        (false, 80u16, trimmed)
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().unwrap_or(default_port);
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty test URL host",
        ));
    }
    Ok((use_tls, host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vless_does_not_silently_drop_configured_flow() {
        let config = crate::config::load_config(
            Some(std::path::Path::new("test.yaml")),
            r#"
proxies:
  - name: vision
    type: vless
    server: 127.0.0.1
    port: 9
    uuid: 00000000-0000-4000-8000-000000000001
    flow: xtls-rprx-vision
"#,
        )
        .unwrap();
        let manager = OutboundManager::new(
            config.proxies,
            &HashMap::new(),
            vec![],
            Arc::new(DnsResolver::new(&crate::config::DnsConfig::default())),
            vec![],
        );
        let target = Target::new("example.invalid", 443).unwrap();
        let err = manager.connect("vision", &target).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("xtls-rprx-vision"));
    }

    #[tokio::test]
    async fn delay_probe_waits_for_a_complete_http_status_line() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 512];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            stream.write_all(b"HTTP/1.1 2").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = stream.write_all(b"04 No Content\r\n\r\n").await;
        });
        let manager = OutboundManager::new(
            vec![],
            &HashMap::new(),
            vec![],
            Arc::new(DnsResolver::new(&crate::config::DnsConfig::default())),
            vec![],
        );
        let result = manager
            .test_delay("DIRECT", &format!("http://{addr}/"), 1500)
            .await;
        server.await.unwrap();
        assert!(
            result.is_ok(),
            "valid split status line rejected: {result:?}"
        );
    }

    #[test]
    fn probe_status_rejects_503_and_non_http() {
        assert_eq!(
            validate_http_probe_status(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap(),
            204
        );
        assert_eq!(
            validate_http_probe_status(b"HTTP/1.1 200 OK\r\n\r\n").unwrap(),
            200
        );
        assert!(validate_http_probe_status(b"HTTP/1.1 503 Service Unavailable\r\n\r\n").is_err());
        assert!(validate_http_probe_status(b"NOT_HTTP_GARBAGE").is_err());
        assert!(validate_http_probe_status(b"\xff\xfe\xfd").is_err());
    }

    #[test]
    fn parse_http_url_detects_https_scheme() {
        let (tls, host, port, path) =
            parse_http_url("https://cp.cloudflare.com/generate_204").unwrap();
        assert!(tls);
        assert_eq!(host, "cp.cloudflare.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/generate_204");
    }
}
