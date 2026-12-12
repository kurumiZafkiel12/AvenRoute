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

use futures_util::stream::{self, StreamExt};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::time::{self, timeout};

use crate::config::{ProxyConfig, ProxyGroupConfig};
use crate::dns::DnsResolver;
use crate::outbound::tls::BoxStream;
use crate::route::Target;

use transport::Transport;

const MAX_GROUP_DEPTH: usize = 16;
const AUTO_PROBE_CONCURRENCY: usize = 8;

// Only these outbound paths dial the proxy server through OutboundManager::dial_transport.
fn check_dialer_proxy(cfg: &ProxyConfig, udp: bool) -> io::Result<()> {
    let Some(hop) = cfg.dialer_proxy.as_deref() else {
        return Ok(());
    };
    if hop.trim().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty dialer-proxy"));
    }
    let kind = cfg.proxy_type.trim().to_ascii_lowercase();
    let supported = match kind.as_str() {
        "anytls" => true,
        "ss" | "shadowsocks" | "trojan" | "vless" => !udp,
        _ => false,
    };
    if !supported {
        let protocol = if udp { "UDP" } else { "TCP" };
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("dialer-proxy is not supported for {kind} {protocol}"),
        ));
    }
    Ok(())
}

pub(crate) fn validate_dialer_proxy(cfg: &ProxyConfig) -> io::Result<()> {
    check_dialer_proxy(cfg, false)?;
    // Omitted UDP leaves TCP-only chains valid. Runtime still checks every UDP request.
    if cfg.udp == Some(true) {
        check_dialer_proxy(cfg, true)?;
    }
    Ok(())
}

fn check_udp_enabled(cfg: &ProxyConfig) -> io::Result<()> {
    if cfg.udp == Some(false) {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "proxy UDP disabled"));
    }
    Ok(())
}

#[derive(Clone)]
#[expect(clippy::large_enum_variant, reason="Keep existing inline protocol state without adding heap allocations")]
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
                if let Some(fp) = proxy.client_fingerprint.as_deref().map(str::trim).filter(|s| {
                    !matches!(s.to_ascii_lowercase().as_str(), "" | "auto" | "native")
                }) {
                    let uses_tls = match ptype.as_str() {
                        "http" | "https" => proxy.tls.unwrap_or(ptype == "https"),
                        "vless" | "vmess" => proxy.tls == Some(true),
                        "anytls" => proxy.tls != Some(false),
                        "trojan" => true,
                        _ => false,
                    };
                    let reality = (ptype == "anytls" && proxy.reality_opts.is_some())
                        || (ptype == "vless" && proxy.reality_opts.as_ref().is_some_and(|opts| opts.public_key.is_some()));
                    let reason = if reality {
                        if !matches!(fp.to_ascii_lowercase().as_str(), "chrome" | "chrome102") {
                            warnings.push(format!("proxy `{}`: unsupported REALITY client-fingerprint `{fp}`; use native, auto, chrome or chrome102", proxy.name));
                        }
                        None
                    } else if matches!(ptype.as_str(), "hysteria2" | "hy2" | "tuic") {
                        Some("the QUIC TLS backend does not support browser profiles")
                    } else if !uses_tls {
                        Some("TLS is not enabled for this proxy")
                    } else if !tls::is_chrome_profile(fp) {
                        Some("only Chrome is supported; using the default rustls backend")
                    } else if !tls::chrome_profile_enabled(fp) {
                        Some("this build does not enable the chrome-tls feature; using rustls")
                    } else {
                        if matches!(ptype.as_str(), "trojan" | "vless") && proxy.udp == Some(true) {
                            warnings.push(format!("proxy `{}`: client-fingerprint `{fp}` applies to TCP connections only; UDP relay still uses rustls", proxy.name));
                        }
                        None
                    };
                    if let Some(reason) = reason {
                        warnings.push(format!("proxy `{}`: ignoring client-fingerprint `{fp}`: {reason}; remove the option to suppress this warning", proxy.name));
                    }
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

    pub(crate) fn has_target(&self, name: &str) -> bool {
        self.lookup_entry(name).is_some()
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
                check_udp_enabled(cfg)?;
                check_dialer_proxy(cfg, true)?;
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
        if let Some(dialer) = cfg.dialer_proxy.as_deref() {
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
            tls::stage("tls handshake");
            if let Some(opts) = &cfg.reality_opts {
                let key = opts.public_key.as_deref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "AnyTLS REALITY requires a public key")
                })?;
                reality::connect_reality(
                    base,
                    sni,
                    key,
                    opts.short_id.as_deref(),
                    &cfg.alpn,
                    cfg.client_fingerprint.as_deref(),
                )
                .await
            } else {
                tls::wrap_profiled_tls(
                    base,
                    sni,
                    cfg.skip_cert_verify,
                    &cfg.alpn,
                    cfg.client_fingerprint.as_deref(),
                    false,
                )
                .await
            }
        })
        .await??;
        tls::stage("anytls auth");
        client.start(stream, password, address).await
    }

    async fn connect_proxy(
        &self,
        cfg: &ProxyConfig,
        target: &Target,
        depth: usize,
    ) -> io::Result<BoxStream> {
        check_dialer_proxy(cfg, false)?;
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
                    cfg.client_fingerprint.as_deref(),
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
                    cfg.client_fingerprint.as_deref(),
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
                    cfg.client_fingerprint.as_deref(),
                    &cfg.alpn,
                    transport,
                    cfg.reality_opts.as_ref(),
                    vision,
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

        let stage = Arc::new(std::sync::Mutex::new(String::from("opening proxy connection")));
        let probe = async {
            let mut stream = self.connect(name, &target).await?;
            if use_tls {
                tls::stage("negotiating TLS with the probe destination");
                stream = tls::wrap_tls(stream, &host, false, &[]).await?;
            }
            tls::stage("writing the HTTP probe");

            let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
                host.clone()
            } else {
                format!("{host}:{port}")
            };
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: AvenRoute/{}\r\nConnection: close\r\n\r\n",
                env!("CARGO_PKG_VERSION")
            );
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            tls::stage("waiting for HTTP response from the probe destination");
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

        timeout(deadline, tls::PROBE_STAGE.scope(stage.clone(), probe)).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("delay probe timed out while {}", stage.lock().unwrap()),
            )
        })?.map_err(|error| {
            let phase = if error.to_string().contains("AnyTLS peer rejected") {
                "anytls auth".to_owned()
            } else { stage.lock().unwrap().clone() };
            io::Error::new(error.kind(), format!("{phase}: {error}"))
        })?;

        let elapsed = start.elapsed().as_millis().min(u128::from(u16::MAX)) as u16;
        if let Ok(mut delays) = self.delays.write() {
            delays.insert(name.to_owned(), elapsed);
        }
        Ok(elapsed)
    }

    /// Run one independent timer per automatic group. The caller cancels this
    /// future on reload, dropping any in-flight probes for this manager.
    pub async fn run_auto_checks(&self) {
        let slots = Semaphore::new(AUTO_PROBE_CONCURRENCY);
        futures_util::future::join_all(self.entries.values().filter_map(|entry| match entry {
            OutboundEntry::Group(group)
                if matches!(group.kind, GroupKind::UrlTest | GroupKind::Fallback) =>
            {
                let slots = &slots;
                Some(async move {
                    let mut ticker = time::interval(group.interval);
                    ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
                    loop {
                        ticker.tick().await;
                        self.refresh_auto_group(group, slots).await;
                    }
                })
            }
            _ => None,
        }))
        .await;
        // With no automatic groups, wait for the caller to cancel on reload.
        std::future::pending::<()>().await;
    }

    async fn refresh_auto_group(&self, group: &ProxyGroupState, slots: &Semaphore) {
        let probes = stream::iter(0..group.members.len()).map(|index| async move {
            let _slot = slots.acquire().await.expect("probe semaphore is never closed");
            let delay = self.test_delay(&group.members[index], &group.test_url, 4000).await.ok();
            (index, delay)
        });
        let winner = match group.kind {
            GroupKind::Fallback => {
                // Consume results in member order, then drop speculative probes.
                let mut ordered = probes.buffered(AUTO_PROBE_CONCURRENCY);
                let mut winner = None;
                while let Some((index, delay)) = ordered.next().await {
                    if delay.is_some() {
                        winner = Some(index);
                        break;
                    }
                }
                winner
            }
            GroupKind::UrlTest => {
                let mut unordered = probes.buffer_unordered(AUTO_PROBE_CONCURRENCY);
                let mut best = None;
                while let Some((index, delay)) = unordered.next().await {
                    if let Some(delay) = delay {
                        let candidate = (delay, index);
                        best = Some(best.map_or(candidate, |old| candidate.min(old)));
                    }
                }
                best.map(|(_, index)| index)
            }
            _ => None,
        };
        if let Some(index) = winner
            && let Ok(mut selected) = group.selected.write()
        {
            selected.clone_from(&group.members[index]);
        }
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
        return Err(io::Error::other(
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

    fn chained_config(kind: &str, udp: &str) -> crate::config::AppConfig {
        crate::config::load_config(
            Some(std::path::Path::new("test.yaml")),
            &format!(
                "strict-routing: true\nproxies:\n  - {{name: relay, type: {kind}, server: example.invalid, port: 443, dialer-proxy: DIRECT{udp}}}\n"
            ),
        )
        .unwrap()
    }

    #[test]
    fn strict_dialer_proxy_rejects_unsupported_tcp_chains() {
        for kind in ["socks", "socks5", "http", "https", "vmess", "hy2", "tuic", "wg"] {
            let err = chained_config(kind, ", udp: false")
                .validate_policy_outbounds(&HashMap::new())
                .unwrap_err();
            assert!(err.to_string().contains("dialer-proxy"), "{kind}: {err}");
            assert!(err.to_string().contains("TCP"), "{kind}: {err}");
        }
    }

    #[test]
    fn strict_dialer_proxy_rejects_unsupported_udp_chains() {
        for kind in ["ss", "trojan", "vless"] {
            let err = chained_config(kind, ", udp: true")
                .validate_policy_outbounds(&HashMap::new())
                .unwrap_err();
            assert!(err.to_string().contains("dialer-proxy"), "{kind}: {err}");
            assert!(err.to_string().contains("UDP"), "{kind}: {err}");
        }
    }

    #[test]
    fn strict_dialer_proxy_accepts_supported_chains() {
        for (kind, udp) in [("ss", ""), ("trojan", ", udp: false"), ("vless", ""), ("anytls", ", udp: true")] {
            chained_config(kind, udp)
                .validate_policy_outbounds(&HashMap::new())
                .unwrap();
        }
    }

    #[tokio::test]
    async fn vision_udp_checks_policy_before_parsing_credentials() {
        let mut cfg = chained_config("vless", "").proxies.pop().unwrap();
        cfg.flow = Some(vision::FLOW.to_owned());
        cfg.reality_opts = Some(crate::config::RealityOpts {
            public_key: Some("dummy".to_owned()),
            ..Default::default()
        });
        // Missing UUID prevents any dial even if a policy guard regresses.
        let dns = DnsResolver::new(&crate::config::DnsConfig::default());
        let target = Target::new("target.invalid", 443).unwrap();
        let err = udp::exchange_udp_via_proxy(&cfg, &target, &[], &dns)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("dialer-proxy"));

        cfg.dialer_proxy = None;
        cfg.udp = Some(false);
        let err = udp::exchange_udp_via_proxy(&cfg, &target, &[], &dns)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("disabled"));
    }

    #[cfg(feature = "chrome-tls")]
    #[tokio::test]
    async fn https_chrome_profile_emits_grease_and_offers_only_http1() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = crate::config::load_config(
            Some(std::path::Path::new("test.yaml")),
            &format!("proxies:\n  - {{name: profile, type: https, server: 127.0.0.1, port: {port}, sni: example.test, client-fingerprint: ' Chrome ', alpn: [h2, http/1.1]}}"),
        )
        .unwrap();
        let manager = OutboundManager::new(
            config.proxies,
            &HashMap::new(),
            vec![],
            Arc::new(DnsResolver::new(&crate::config::DnsConfig::default())),
            vec![],
        );
        let target = Target::new("target.test", 443).unwrap();
        let capture = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut record = [0; 5];
            socket.read_exact(&mut record).await.unwrap();
            assert_eq!(record[0], 22);
            let mut hello = vec![0; u16::from_be_bytes([record[3], record[4]]) as usize];
            socket.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello[0], 1);
            hello
        };
        let (result, hello) = timeout(Duration::from_secs(5), async {
            tokio::join!(manager.connect("profile", &target), capture)
        })
        .await
        .unwrap();
        assert!(result.is_err(), "capture server never completes TLS");
        let cipher_offset = 41 + usize::from(hello[38]);
        let first = &hello[cipher_offset..cipher_offset + 2];
        assert!(first[0] == first[1] && first[0] & 0x0f == 0x0a, "first cipher: {first:02x?}");
        let cipher_len = u16::from_be_bytes(hello[cipher_offset - 2..cipher_offset].try_into().unwrap());
        let compression_offset = cipher_offset + usize::from(cipher_len);
        let mut extensions = &hello[compression_offset + 3 + usize::from(hello[compression_offset])..];
        let alpn = loop {
            assert!(extensions.len() >= 4, "no ALPN extension");
            let kind = u16::from_be_bytes(extensions[..2].try_into().unwrap());
            let len = usize::from(u16::from_be_bytes(extensions[2..4].try_into().unwrap()));
            if kind == 16 {
                break &extensions[4..4 + len];
            }
            extensions = &extensions[4 + len..];
        };
        assert_eq!(alpn, b"\x00\x09\x08http/1.1");
        assert!(manager.warnings.is_empty(), "{:?}", manager.warnings);
    }

    #[test]
    fn client_fingerprint_warnings_distinguish_tls_and_reality() {
        let config = crate::config::load_config(
            Some(std::path::Path::new("test.yaml")),
            r#"
proxies:
  - {name: ordinary, type: vless, server: example.invalid, port: 443, tls: true, client-fingerprint: firefox}
  - {name: plaintext, type: http, server: example.invalid, port: 80, client-fingerprint: chrome}
  - {name: ordinary-default, type: https, server: example.invalid, port: 443}
  - {name: invalid-reality, type: vless, server: example.invalid, port: 443, reality-opts: {public-key: dummy}, client-fingerprint: firefox}
  - {name: anytls-reality, type: anytls, server: example.invalid, port: 443, reality-opts: {public-key: dummy}, client-fingerprint: ' Chrome102 '}
  - name: reality-provider
    type: vless
    server: example.invalid
    port: 443
    reality-opts: {public-key: dummy}
    client-fingerprint: chrome
"#,
        )
        .unwrap();
        let mut proxies = config.proxies;
        let provider = HashMap::from([("example".to_owned(), vec![proxies.pop().unwrap()])]);
        let manager = OutboundManager::new(
            proxies,
            &provider,
            vec![],
            Arc::new(DnsResolver::new(&crate::config::DnsConfig::default())),
            vec![],
        );
        assert_eq!(manager.warnings.len(), 3, "{:?}", manager.warnings);
        assert!(manager.warnings.iter().any(|w| w.contains("`ordinary`")
            && w.contains("`firefox`") && w.contains("rustls") && w.contains("remove")));
        assert!(manager.warnings.iter().any(|w| w.contains("`plaintext`")
            && w.contains("not enabled")));
        assert!(manager.warnings.iter().any(|w| w.contains("`invalid-reality`")
            && w.contains("`firefox`") && w.contains("unsupported REALITY")));
        assert!(!manager.warnings.iter().any(|w| w.contains("`reality-provider`")
            || w.contains("`anytls-reality`")));
    }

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

    #[tokio::test]
    async fn fallback_probes_overlap_but_prefer_the_first_healthy_member() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = crate::config::load_config(
            Some(std::path::Path::new("test.yaml")),
            &format!(
                "proxy-groups:\n  - {{name: first, type: select, proxies: [DIRECT]}}\n  - {{name: second, type: select, proxies: [DIRECT]}}\n  - {{name: auto, type: fallback, proxies: [REJECT, first, second], url: 'http://{addr}/'}}\n"
            ),
        )
        .unwrap();
        let manager = OutboundManager::new(
            config.proxies,
            &HashMap::new(),
            config.proxy_groups,
            Arc::new(DnsResolver::new(&crate::config::DnsConfig::default())),
            vec![],
        );
        let server = async {
            let (mut first, _) = listener.accept().await.unwrap();
            let (mut second, _) = listener.accept().await.unwrap();
            let mut request = [0; 512];
            assert!(second.read(&mut request).await.unwrap() > 0);
            let response = b"HTTP/1.1 204 No Content\r\n\r\n";
            second.write_all(response).await.unwrap();
            // Wait for this probe to finish before responding to the first.
            let mut remaining = Vec::new();
            second.read_to_end(&mut remaining).await.unwrap();
            assert!(first.read(&mut request).await.unwrap() > 0);
            first.write_all(response).await.unwrap();
        };
        let OutboundEntry::Group(group) = &manager.entries["auto"] else {
            panic!("expected fallback group");
        };
        let slots = Semaphore::new(AUTO_PROBE_CONCURRENCY);
        timeout(Duration::from_secs(2), async {
            tokio::join!(manager.refresh_auto_group(group, &slots), server);
        })
        .await
        .expect("both probes should be in flight before either gets a response");
        assert_eq!(manager.snapshot_proxy("auto").unwrap()["now"], "first");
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
