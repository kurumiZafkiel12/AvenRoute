use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use ipnet::IpNet;
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl RouteMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "rule" => Some(Self::Rule),
            "global" => Some(Self::Global),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCredential {
    pub username: String,
    pub password: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct TunConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default, rename = "auto-route")]
    pub auto_route: bool,
    #[serde(default, rename = "route-address")]
    pub route_addresses: Vec<IpNet>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default, rename = "dns-hijack")]
    pub dns_hijack: Vec<String>,
    #[serde(default, rename = "sniff-tcp")]
    pub sniff_tcp: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub source_format: String,
    pub strict_routing: bool,
    pub socks5: Option<SocketAddr>,
    pub http_connect: Option<SocketAddr>,
    pub redir: Option<SocketAddr>,
    pub mixed: Option<SocketAddr>,
    pub allow_lan: bool,
    pub mode: RouteMode,
    pub log_level: String,
    pub max_connections: usize,
    pub external_controller: Option<SocketAddr>,
    pub secret: Option<String>,
    pub authentication: Vec<AuthCredential>,
    pub mmdb_path: Option<String>,
    pub dns: DnsConfig,
    pub tun: TunConfig,
    pub proxies: Vec<ProxyConfig>,
    pub proxy_groups: Vec<ProxyGroupConfig>,
    pub proxy_providers: BTreeMap<String, ProxyProviderConfig>,
    pub rule_providers: BTreeMap<String, RuleProviderConfig>,
    pub rules: Vec<RawRule>,
    pub default_target: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum RawRule {
    Mrs(std::sync::Arc<crate::mrs::Set>),
    /// Structured rule from TOML or parsed provider
    Structured {
        kind: String,
        value: String,
        target: String,
        no_resolve: bool,
    },
    /// Raw Mihomo comma-separated rule string, e.g. "DOMAIN-SUFFIX,google.com,Proxy"
    Mihomo(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum DnsPolicyServers {
    One(String),
    Many(Vec<String>),
}

impl DnsPolicyServers {
    pub fn as_slice(&self) -> &[String] {
        match self {
            Self::One(server) => std::slice::from_ref(server),
            Self::Many(servers) => servers,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DnsConfig {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub enable: bool,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default, rename = "system-resolver-fallback", alias = "system_resolver_fallback")]
    pub system_resolver_fallback: Option<bool>,
    #[serde(default, rename = "enhanced-mode", alias = "enhanced_mode")]
    pub enhanced_mode: Option<String>,
    #[serde(default, rename = "fake-ip-range", alias = "fake_ip_range")]
    pub fake_ip_range: Option<String>,
    #[serde(default, rename = "fake-ip-filter", alias = "fake_ip_filter", deserialize_with = "deserialize_null_default")]
    pub fake_ip_filter: Vec<String>,
    #[serde(default, rename = "default-nameserver", alias = "default_nameserver", deserialize_with = "deserialize_null_default")]
    pub default_nameserver: Vec<String>,
    #[serde(default, rename = "proxy-server-nameserver", deserialize_with = "deserialize_null_default")]
    pub proxy_server_nameserver: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub nameserver: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub fallback: Vec<String>,
    #[serde(default, rename = "nameserver-policy", deserialize_with = "deserialize_null_default")]
    pub nameserver_policy: BTreeMap<String, DnsPolicyServers>,
    #[serde(default, flatten)]
    pub extra: BTreeMap<String,serde_yaml::Value>,
    #[serde(default, rename = "geosite-path", alias="geodata-path")]
    pub geosite_path: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct WsOpts {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default, rename = "v2ray-http-upgrade")]
    pub http_upgrade: bool,
    #[serde(default, deserialize_with = "deserialize_string_map")]
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct XHttpOpts {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default, rename = "x-padding-bytes", deserialize_with = "deserialize_port_opt")]
    pub padding: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_string_map")]
    pub headers: HashMap<String, String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct GrpcOpts {
    #[serde(default, rename = "grpc-service-name")]
    pub grpc_service_name: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct RealityOpts {
    #[serde(default, rename = "public-key")]
    pub public_key: Option<String>,
    #[serde(default, rename = "short-id")]
    pub short_id: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(default)]
    pub server: String,
    #[serde(default, deserialize_with = "deserialize_u16_flex")]
    pub port: u16,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default, alias = "servername")]
    pub sni: Option<String>,
    #[serde(default, rename = "skip-cert-verify", deserialize_with = "deserialize_null_default")]
    pub skip_cert_verify: bool,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "ws-opts", alias = "httpupgrade-opts")]
    pub ws_opts: Option<WsOpts>,
    #[serde(default, rename = "grpc-opts")]
    pub grpc_opts: Option<GrpcOpts>,
    #[serde(default, rename = "xhttp-opts", alias = "splithttp-opts")]
    pub xhttp_opts: Option<XHttpOpts>,
    #[serde(default, rename = "reality-opts")]
    pub reality_opts: Option<RealityOpts>,
    #[serde(default)]
    pub udp: Option<bool>,
    #[serde(default, rename = "packet-encoding")]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub mux: bool,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default, rename = "client-fingerprint")]
    pub client_fingerprint: Option<String>,
    #[serde(default, rename = "alterId", deserialize_with = "deserialize_port_opt")]
    pub alter_id: Option<u16>,
    // Hysteria2 / TUIC fields
    #[serde(default, deserialize_with = "deserialize_opt_string_flex")]
    pub up: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_flex")]
    pub down: Option<String>,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default, rename = "obfs-password")]
    pub obfs_password: Option<String>,
    #[serde(default, rename = "congestion-controller")]
    pub congestion_controller: Option<String>,
    // WireGuard fields
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default, rename = "private-key")]
    pub private_key: Option<String>,
    #[serde(default, rename = "public-key")]
    pub public_key: Option<String>,
    #[serde(default, rename = "pre-shared-key")]
    pub pre_shared_key: Option<String>,
    #[serde(default, deserialize_with = "deserialize_port_opt")]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub reserved: Option<Vec<u8>>,
    #[serde(default, rename = "dialer-proxy")]
    pub dialer_proxy: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_flex")]
    pub ports: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct ProxyGroupConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub proxies: Vec<String>,
    #[serde(default, rename = "use", deserialize_with = "deserialize_null_default")]
    pub use_providers: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default, deserialize_with = "deserialize_u64_opt")]
    pub interval: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_u64_opt")]
    pub tolerance: Option<u64>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct ProxyProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct RuleProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(default)]
    pub behavior: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

// --- Legacy TOML format (v0.0.1 compatibility) ---

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyTomlConfig {
    socks5: SocketAddr,
    http_connect: SocketAddr,
    default_action: LegacyAction,
    #[serde(default)]
    dns: DnsConfig,
    #[serde(default)]
    rules: Vec<LegacyRule>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LegacyAction {
    Direct,
    Reject,
}

impl LegacyAction {
    fn as_target(self) -> &'static str {
        match self {
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "match", rename_all = "snake_case", deny_unknown_fields)]
enum LegacyRule {
    Domain { value: String, action: LegacyAction },
    DomainSuffix { value: String, action: LegacyAction },
    IpCidr { value: IpNet, action: LegacyAction },
}

// --- Mihomo / Clash YAML format ---

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

fn deserialize_port_opt<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_yaml::Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(value) => match value {
            serde_yaml::Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
            serde_yaml::Value::String(s) => s.trim().parse::<u16>().ok(),
            _ => None,
        }.map(Some).ok_or_else(|| serde::de::Error::custom("expected an integer from 0 to 65535")),
    }
}

fn deserialize_u16_flex<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(deserialize_port_opt(deserializer)?.unwrap_or(0))
}

fn deserialize_u64_opt<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_yaml::Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(serde_yaml::Value::Number(n)) => Ok(n.as_u64()),
        Some(serde_yaml::Value::String(s)) => Ok(s.trim().parse::<u64>().ok()),
        _ => Ok(None),
    }
}

fn deserialize_opt_string_flex<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_yaml::Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(serde_yaml::Value::String(s)) => Ok(Some(s)),
        Some(serde_yaml::Value::Number(n)) => Ok(Some(n.to_string())),
        Some(serde_yaml::Value::Bool(b)) => Ok(Some(b.to_string())),
        _ => Ok(None),
    }
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_yaml::Value> = Option::deserialize(deserializer)?;
    match val {
        None | Some(serde_yaml::Value::Null) => Ok(Vec::new()),
        Some(serde_yaml::Value::String(s)) => Ok(vec![s]),
        Some(serde_yaml::Value::Sequence(seq)) => Ok(seq
            .into_iter()
            .filter_map(|v| match v {
                serde_yaml::Value::String(s) => Some(s),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect()),
        _ => Ok(Vec::new()),
    }
}

fn deserialize_string_map<'de, D>(deserializer: D) -> Result<HashMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_yaml::Value> = Option::deserialize(deserializer)?;
    let mut out = HashMap::new();
    if let Some(serde_yaml::Value::Mapping(map)) = val {
        for (k, v) in map {
            if let Some(ks) = k.as_str() {
                let vs = match v {
                    serde_yaml::Value::String(s) => s,
                    serde_yaml::Value::Number(n) => n.to_string(),
                    serde_yaml::Value::Bool(b) => b.to_string(),
                    serde_yaml::Value::Sequence(seq) => seq
                        .into_iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect::<Vec<_>>()
                        .join(", "),
                    _ => continue,
                };
                out.insert(ks.to_owned(), vs);
            }
        }
    }
    Ok(out)
}

#[derive(Deserialize, Default)]
struct MihomoYamlConfig {
    #[serde(default, rename = "strict-routing")]
    strict_routing: bool,
    #[serde(default, deserialize_with = "deserialize_port_opt")]
    port: Option<u16>,
    #[serde(default, rename = "socks-port", deserialize_with = "deserialize_port_opt")]
    socks_port: Option<u16>,
    #[serde(default, rename = "mixed-port", deserialize_with = "deserialize_port_opt")]
    mixed_port: Option<u16>,
    #[serde(default, rename="redir-port", deserialize_with="deserialize_port_opt")]
    redir_port: Option<u16>,
    #[serde(default, rename = "allow-lan", deserialize_with = "deserialize_null_default")]
    allow_lan: bool,
    #[serde(default, rename = "bind-address")]
    bind_address: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default, rename = "log-level")]
    log_level: Option<String>,
    #[serde(default, rename = "max-connections")]
    max_connections: Option<usize>,
    #[serde(default, rename = "external-controller")]
    external_controller: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    authentication: Vec<String>,
    #[serde(default, rename = "mmdb-path")]
    mmdb_path: Option<String>,
    #[serde(default, rename = "geosite-path", alias = "geodata-path")]
    site_path: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    dns: DnsConfig,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tun: TunConfig,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    proxies: Vec<serde_yaml::Value>,
    #[serde(default, rename = "proxy-groups", deserialize_with = "deserialize_null_default")]
    proxy_groups: Vec<serde_yaml::Value>,
    #[serde(default, rename = "proxy-providers", deserialize_with = "deserialize_null_default")]
    proxy_providers: BTreeMap<String, serde_yaml::Value>,
    #[serde(default, rename = "rule-providers", deserialize_with = "deserialize_null_default")]
    rule_providers: BTreeMap<String, serde_yaml::Value>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    rules: Vec<String>,
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_yaml::Value>,
}

pub fn load_config(path: Option<&Path>, content: &str) -> io::Result<AppConfig> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    if content.lines().all(|s| s.trim().is_empty() || s.trim_start().starts_with('#')) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty configuration: no inbound configured"));
    }
    let ext = path
        .and_then(|p| p.extension())
        .and_then(|ext| ext.to_str())
        .map(|s| s.to_ascii_lowercase());

    if ext.as_deref() == Some("json") || content.trim_start().starts_with('{') {
        return parse_singbox_json(content);
    }

    let is_yaml = ext
        .as_deref()
        .map(|e| matches!(e, "yaml" | "yml"))
        .unwrap_or_else(|| looks_like_yaml(content));

    let cfg = if is_yaml {
        parse_mihomo_yaml(content)
    } else {
        parse_legacy_toml(content)
    }?;
    crate::dns::validate_config(&cfg.dns)?;
    Ok(cfg)
}

fn looks_like_yaml(content: &str) -> bool {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("[[") || trimmed.starts_with('[') {
            return false;
        }
        if let Some(colon) = trimmed.find(':') {
            let eq = trimmed.find('=');
            if eq.is_none_or(|eq| colon < eq) {
                return true;
            }
        }
        return false;
    }
    false
}

fn parse_legacy_toml(content: &str) -> io::Result<AppConfig> {
    let legacy: LegacyTomlConfig = toml::from_str(content)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TOML parse error: {e}")))?;
    if !legacy.socks5.ip().is_loopback() || !legacy.http_connect.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "listeners must bind to loopback in legacy TOML config",
        ));
    }
    let rules = legacy
        .rules
        .into_iter()
        .map(|rule| match rule {
            LegacyRule::Domain { value, action } => RawRule::Structured {
                kind: "DOMAIN".to_owned(),
                value,
                target: action.as_target().to_owned(),
                no_resolve: false,
            },
            LegacyRule::DomainSuffix { value, action } => RawRule::Structured {
                kind: "DOMAIN-SUFFIX".to_owned(),
                value,
                target: action.as_target().to_owned(),
                no_resolve: false,
            },
            LegacyRule::IpCidr { value, action } => RawRule::Structured {
                kind: "IP-CIDR".to_owned(),
                value: value.to_string(),
                target: action.as_target().to_owned(),
                no_resolve: false,
            },
        })
        .collect();

    Ok(AppConfig {
        source_format: "legacy-toml".to_owned(),
        strict_routing: false,
        socks5: Some(legacy.socks5),
        http_connect: Some(legacy.http_connect),
        redir: None,
        mixed: None,
        allow_lan: false,
        mode: RouteMode::Rule,
        log_level: "info".to_owned(),
        max_connections: 1024,
        external_controller: None,
        secret: None,
        authentication: Vec::new(),
        mmdb_path: None,
        dns: legacy.dns,
        tun: TunConfig::default(),
        proxies: Vec::new(),
        proxy_groups: Vec::new(),
        proxy_providers: BTreeMap::new(),
        rule_providers: BTreeMap::new(),
        rules,
        default_target: legacy.default_action.as_target().to_owned(),
        warnings: Vec::new(),
    })
}

pub(crate) fn item_label(kind: &str, idx: usize, item: &serde_yaml::Value) -> String {
    let mut label = format!("{kind} #{}", idx + 1);
    if let Some(name) = item.get("name").and_then(serde_yaml::Value::as_str) {
        label.push_str(&format!(" ({name:?})"));
    }
    label
}

fn parse_mihomo_yaml(content: &str) -> io::Result<AppConfig> {
    if content.trim_start().starts_with('[') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "YAML root must be a mapping"));
    }
    let mut yaml: MihomoYamlConfig = serde_yaml::from_str(content)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("YAML parse error: {e}")))?;

    if yaml.site_path.is_some() { yaml.dns.geosite_path = yaml.site_path.take(); }
    let strict = yaml.strict_routing;
    let mut warnings = Vec::new();
    if yaml.log_level.is_some() {
        warnings.push("log-level is ignored; log filtering is not implemented".to_owned());
    }
    if yaml.tun.stack.is_some() {
        warnings.push("tun.stack is ignored; AvenRoute uses its built-in stack".to_owned());
    }
    if yaml.max_connections.is_some_and(|n| !(1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&n)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "max-connections outside supported range"));
    }
    for key in yaml.dns.extra.keys(){
        if strict {return Err(strict_policy_error(format!("unsupported dns field: {key}")))}
        warnings.push(format!("ignored unsupported dns field: {key}"));
    }
    for key in yaml.unknown.keys() {
        if strict {
            return Err(strict_policy_error(format!("unsupported YAML field `{key}`")));
        }
        warnings.push(format!("ignored unsupported YAML field: `{key}`"));
    }

    let bind_ip = resolve_bind_ip(yaml.allow_lan, yaml.bind_address.as_deref())?;
    let mixed = yaml.mixed_port.map(|p| SocketAddr::new(bind_ip, p));
    let socks5 = yaml.socks_port.map(|p| SocketAddr::new(bind_ip, p));
    let http_connect = yaml.port.map(|p| SocketAddr::new(bind_ip, p));

    let redir = yaml.redir_port.map(|p| SocketAddr::new(bind_ip,p));
    if redir.is_some_and(|a| !cfg!(target_os="linux") || !a.is_ipv4() || a.port()==0) {
        return Err(io::Error::new(io::ErrorKind::Unsupported,"redir-port requires Linux IPv4 TCP"));
    }
    let mode = match yaml.mode.as_deref() {
        Some(raw) => match RouteMode::parse(raw) {
            Some(mode) => mode,
            None => {
                if strict {
                    return Err(strict_policy_error(format!("unknown mode `{raw}`")));
                }
                warnings.push(format!("unknown mode `{raw}`, falling back to `rule`"));
                RouteMode::Rule
            }
        },
        None => RouteMode::Rule,
    };

    let external_controller = match yaml.external_controller.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            let normalized = if trimmed.starts_with(':') {
                format!("127.0.0.1{trimmed}")
            } else {
                trimmed.to_owned()
            };
            match normalized.parse::<SocketAddr>() {
                Ok(addr) => Some(addr),
                Err(_) => {
                    warnings.push(format!(
                        "invalid external-controller address `{trimmed}`, controller disabled"
                    ));
                    None
                }
            }
        }
        _ => None,
    };

    let mut authentication = Vec::new();
    for entry in &yaml.authentication {
        if let Some((user, pass)) = entry.split_once(':') {
            authentication.push(AuthCredential {
                username: user.to_owned(),
                password: pass.to_owned(),
            });
        } else {
            warnings.push(format!("ignored malformed authentication entry `{entry}`"));
        }
    }

    let mut proxies = Vec::new();
    for (idx, item) in yaml.proxies.into_iter().enumerate() {
        let label = item_label("proxy", idx, &item);
        match serde_yaml::from_value::<ProxyConfig>(item) {
            Ok(p) => proxies.push(p),
            Err(_) if strict => return Err(strict_policy_error(format!("malformed {label}"))),
            Err(_) => warnings.push(format!("skipped malformed {label}")),
        }
    }
    let mut proxy_groups = Vec::new();
    for (idx, item) in yaml.proxy_groups.into_iter().enumerate() {
        let label = item_label("proxy-group", idx, &item);
        match serde_yaml::from_value::<ProxyGroupConfig>(item) {
            Ok(g) => proxy_groups.push(g),
            Err(_) if strict => return Err(strict_policy_error(format!("malformed {label}"))),
            Err(_) => warnings.push(format!("skipped malformed {label}")),
        }
    }
    let mut proxy_providers = BTreeMap::new();
    for (name, item) in yaml.proxy_providers {
        match serde_yaml::from_value::<ProxyProviderConfig>(item) {
            Ok(p) => {
                proxy_providers.insert(name, p);
            }
            Err(_) if strict => return Err(strict_policy_error(format!("malformed proxy-provider `{name}`"))),
            Err(err) => warnings.push(format!("skipped malformed proxy-provider `{name}`: {err}")),
        }
    }
    let mut rule_providers = BTreeMap::new();
    for (name, item) in yaml.rule_providers {
        match serde_yaml::from_value::<RuleProviderConfig>(item) {
            Ok(r) => {
                rule_providers.insert(name, r);
            }
            Err(_) if strict => return Err(strict_policy_error(format!("malformed rule-provider `{name}`"))),
            Err(err) => warnings.push(format!("skipped malformed rule-provider `{name}`: {err}")),
        }
    }

    let rules = yaml.rules.into_iter().map(RawRule::Mihomo).collect();

    Ok(AppConfig {
        source_format: "mihomo-yaml".to_owned(),
        strict_routing: strict,
        socks5,
        http_connect,
        redir,
        mixed,
        allow_lan: yaml.allow_lan,
        mode,
        log_level: yaml.log_level.unwrap_or_else(|| "info".to_owned()),
        max_connections: yaml.max_connections.unwrap_or(1024),
        external_controller,
        secret: yaml.secret.filter(|s| !s.is_empty()),
        authentication,
        mmdb_path: yaml.mmdb_path,
        dns: yaml.dns,
        tun: yaml.tun,
        proxies,
        proxy_groups,
        proxy_providers,
        rule_providers,
        rules,
        default_target: if strict { "REJECT" } else { "DIRECT" }.to_owned(),
        warnings,
    })
}

pub(crate) fn strict_policy_error(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("strict routing: {message}"))
}

impl AppConfig {
    pub(crate) fn validate_policy_outbounds(
        &self,
        proxy_sets: &HashMap<String, Vec<ProxyConfig>>,
    ) -> io::Result<Vec<String>> {
        let mut warnings = Vec::new();
        let mut missing = |message: String| -> io::Result<()> {
            if self.strict_routing { return Err(strict_policy_error(message)); }
            warnings.push(message);
            Ok(())
        };
        let mut names = HashSet::from(["DIRECT", "REJECT", "PASS"]);
        for name in self.proxies.iter().chain(proxy_sets.values().flatten()).map(|p| p.name.as_str())
            .chain(self.proxy_groups.iter().map(|g| g.name.as_str()))
        {
            if name.trim().is_empty() || name.trim() != name || name.contains(',')
                || ["DIRECT", "REJECT", "PASS"].iter().any(|builtin| name.eq_ignore_ascii_case(builtin))
                || !names.insert(name)
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid, reserved, or duplicate outbound name `{name}`")));
            }
        }
        let known = |name: &str| names.contains(name) || name.eq_ignore_ascii_case("DIRECT") || name.eq_ignore_ascii_case("REJECT");
        for proxy in self.proxies.iter().chain(proxy_sets.values().flatten()) {
            if self.strict_routing && (proxy.server.trim().is_empty() || proxy.port == 0) {
                return Err(strict_policy_error(format!("proxy `{}` requires a server and nonzero port", proxy.name)));
            }
            if let Some(name) = &proxy.dialer_proxy && !known(name) {
                missing(format!("proxy `{}` references unknown dialer-proxy `{name}`", proxy.name))?;
            }
            if !self.strict_routing { continue; }
            crate::outbound::validate_dialer_proxy(proxy)
                .map_err(|err| strict_policy_error(format!("proxy `{}`: {err}", proxy.name)))?;
        }
        for group in &self.proxy_groups {
            for name in group.proxies.iter().filter(|name| !known(name)) {
                missing(format!("proxy-group `{}` references unknown outbound `{name}`", group.name))?;
            }
            if !self.strict_routing { continue; }
            if !matches!(group.group_type.trim().to_ascii_lowercase().as_str(), "select" | "url-test" | "fallback" | "load-balance") {
                return Err(strict_policy_error(format!("unsupported proxy-group type `{}` for `{}`", group.group_type, group.name)));
            }
            if let Some(key) = group.extra.keys().min() {
                return Err(strict_policy_error(format!("unsupported proxy-group field `{key}` for `{}`", group.name)));
            }
        }
        Ok(warnings)
    }
}

fn resolve_bind_ip(allow_lan: bool, bind_address: Option<&str>) -> io::Result<IpAddr> {
    if let Some(raw) = bind_address {
        let trimmed = raw.trim();
        if trimmed == "*" || trimmed == "0.0.0.0" {
            return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        }
        if trimmed == "::" {
            return Ok(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(ip);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid bind-address: {trimmed}"),
        ));
    }
    if allow_lan {
        Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    } else {
        Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }
}

fn json_u16(obj: &serde_json::Value, key: &str) -> io::Result<Option<u16>> {
    obj.get(key).map(|v| {
        v.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or_else(||
            io::Error::new(io::ErrorKind::InvalidInput, format!("{key} must be an integer from 0 to 65535")))
    }).transpose()
}

/// Compile a sing-box JSON configuration into AvenRoute's unified internal IR (`AppConfig`).
fn parse_singbox_json(content: &str) -> io::Result<AppConfig> {
    let root: serde_json::Value = serde_json::from_str(content)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("sing-box JSON parse error: {e}")))?;
    if root.as_object().is_some_and(|map| map.is_empty()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty configuration: no inbound configured"));
    }
    if !root.is_object() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "JSON root must be an object"));
    }
    let mut warnings = Vec::new();
    let mut mixed = None;
    let mut socks5 = None;
    let mut http_connect = None;
    let mut allow_lan = false;
    let mut tun = TunConfig::default();

    if let Some(inbounds) = root.get("inbounds").and_then(|v| v.as_array()) {
        for inb in inbounds {
            let kind = inb.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let listen = inb.get("listen").and_then(|v| v.as_str()).unwrap_or("127.0.0.1");
            let port = json_u16(inb, "listen_port")?.unwrap_or(0);
            let ip: IpAddr = listen.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid inbound listen IP"))?;
            if !ip.is_loopback() {
                allow_lan = true;
            }
            match kind {
                "mixed" => mixed = Some(SocketAddr::new(ip, port)),
                "socks" => socks5 = Some(SocketAddr::new(ip, port)),
                "http" => http_connect = Some(SocketAddr::new(ip, port)),
                "tun" => {
                    tun.enable = true;
                    tun.device = inb.get("interface_name").and_then(|v| v.as_str()).map(str::to_owned);
                    tun.auto_route = inb.get("auto_route").and_then(|v| v.as_bool()).unwrap_or(true);
                }
                other => warnings.push(format!("sing-box: ignored unsupported inbound `{other}`")),
            }
        }
    }
    let mut proxies = Vec::new();
    let mut proxy_groups = Vec::new();
    if let Some(outbounds) = root.get("outbounds").and_then(|v| v.as_array()) {
        for ob in outbounds {
            let tag = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("").to_owned();
            let kind = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if tag.is_empty() {
                continue;
            }
            match kind {
                "direct" | "block" | "dns" => {}
                "selector" | "urltest" => {
                    let members = ob
                        .get("outbounds")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(str::to_owned))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    proxy_groups.push(ProxyGroupConfig {
                        name: tag,
                        group_type: if kind == "urltest" { "url-test" } else { "select" }.to_owned(),
                        proxies: members,
                        use_providers: Vec::new(),
                        url: ob.get("url").and_then(|v| v.as_str()).map(str::to_owned),
                        interval: Some(300),
                        tolerance: None,
                        extra: HashMap::new(),
                    });
                }
                "shadowsocks" | "vmess" | "trojan" | "vless" | "hysteria2" | "tuic" | "wireguard"
                | "socks" | "http" | "anytls" => {
                    let tls_obj = ob.get("tls");
                    let tls_enabled = tls_obj.and_then(|t| t.get("enabled")).and_then(|v| v.as_bool());
                    let sni = tls_obj
                        .and_then(|t| t.get("server_name"))
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    let skip_cert = tls_obj
                        .and_then(|t| t.get("insecure"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let reality_opts = tls_obj.and_then(|t| t.get("reality")).and_then(|r| {
                        if r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
                            Some(RealityOpts {
                                public_key: r.get("public_key").and_then(|v| v.as_str()).map(str::to_owned),
                                short_id: r.get("short_id").and_then(|v| v.as_str()).map(str::to_owned),
                            })
                        } else {
                            None
                        }
                    });
                    let transport = ob.get("transport");
                    let net_type = transport.and_then(|t| t.get("type")).and_then(|v| v.as_str()).map(str::to_owned);
                    let ws_opts = if matches!(net_type.as_deref(), Some("ws" | "httpupgrade")) {
                        Some(WsOpts {
                            path: transport.and_then(|t| t.get("path")).and_then(|v| v.as_str()).map(str::to_owned),
                            host: transport.and_then(|t| t.get("host")).and_then(|v| v.as_str()).map(str::to_owned),
                            http_upgrade: false,
                            headers: transport
                                .and_then(|t| t.get("headers"))
                                .and_then(|v| v.as_object())
                                .into_iter()
                                .flatten()
                                .filter_map(|(name, value)| {
                                    let header = if let Some(text) = value.as_str() {
                                        text.to_owned()
                                    } else {
                                        value.as_array()?.iter().map(|v| v.as_str()).collect::<Option<Vec<_>>>()?.join(", ")
                                    };
                                    Some((name.clone(), header))
                                })
                                .collect(),
                        })
                    } else {
                        None
                    };
                    let xhttp_opts = if matches!(net_type.as_deref(), Some("xhttp" | "splithttp")) {
                        Some(serde_json::from_value::<XHttpOpts>(transport.ok_or(io::ErrorKind::InvalidInput)?.clone())
                            .map_err(io::Error::other)?)
                    } else {
                        None
                    };
                    let grpc_opts = if net_type.as_deref() == Some("grpc") {
                        Some(GrpcOpts {
                            grpc_service_name: transport
                                .and_then(|t| t.get("service_name"))
                                .and_then(|v| v.as_str())
                                .map(str::to_owned),
                        })
                    } else {
                        None
                    };
                    proxies.push(ProxyConfig {
                        name: tag,
                        proxy_type: if kind == "shadowsocks" { "ss" } else { kind }.to_owned(),
                        server: ob.get("server").and_then(|v| v.as_str()).unwrap_or("").to_owned(),
                        port: json_u16(ob, "server_port")?.unwrap_or(0),
                        cipher: ob
                            .get("method")
                            .or_else(|| ob.get("security"))
                            .and_then(|v| v.as_str())
                            .map(str::to_owned),
                        password: ob.get("password").and_then(|v| v.as_str()).map(str::to_owned),
                        uuid: ob.get("uuid").and_then(|v| v.as_str()).map(str::to_owned),
                        username: ob.get("username").and_then(|v| v.as_str()).map(str::to_owned),
                        tls: tls_enabled,
                        sni,
                        skip_cert_verify: skip_cert,
                        alpn: if kind == "anytls" || net_type.as_deref() == Some("httpupgrade") {
                            tls_obj
                                .and_then(|tls| tls.get("alpn"))
                                .and_then(|alpn| alpn.as_array())
                                .into_iter()
                                .flatten()
                                .filter_map(|entry| entry.as_str().map(str::to_owned))
                                .collect()
                        } else {
                            Vec::new()
                        },
                        network: net_type,
                        ws_opts,
                        grpc_opts,
                        xhttp_opts,
                        reality_opts,
                        udp: Some(true),
                        packet_encoding: ob.get("packet_encoding").and_then(|v| v.as_str()).map(str::to_owned),
                        mux: ob.get("mux").and_then(|value| value.as_bool()).unwrap_or(false),
                        flow: ob.get("flow").and_then(|v| v.as_str()).map(str::to_owned),
                        client_fingerprint: tls_obj
                            .and_then(|tls| tls.get("utls"))
                            .filter(|utls| utls.get("enabled").and_then(|value| value.as_bool()) == Some(true))
                            .and_then(|utls| utls.get("fingerprint"))
                            .and_then(|value| value.as_str()).map(str::to_owned),
                        alter_id: Some(0),
                        up: None,
                        down: None,
                        obfs: ob
                            .get("obfs")
                            .and_then(|o| o.get("type"))
                            .and_then(|v| v.as_str())
                            .map(str::to_owned),
                        obfs_password: ob
                            .get("obfs")
                            .and_then(|o| o.get("password"))
                            .and_then(|v| v.as_str())
                            .map(str::to_owned),
                        congestion_controller: None,
                        ip: ob
                            .get("local_address")
                            .and_then(|v| v.as_array())
                            .and_then(|a| a.first())
                            .and_then(|v| v.as_str())
                            .map(str::to_owned),
                        ipv6: None,
                        private_key: ob.get("private_key").and_then(|v| v.as_str()).map(str::to_owned),
                        public_key: ob.get("peer_public_key").and_then(|v| v.as_str()).map(str::to_owned),
                        pre_shared_key: ob.get("pre_shared_key").and_then(|v| v.as_str()).map(str::to_owned),
                        mtu: json_u16(ob, "mtu")?,
                        reserved: None,
                        dialer_proxy: ob.get("detour").and_then(|v| v.as_str()).map(str::to_owned),
                        ports: None,
                        extra: HashMap::new(),
                    });
                }
                other => warnings.push(format!("sing-box: ignored unsupported outbound `{tag}` ({other})")),
            }
        }
    }

    let mut rules = Vec::new();
    let default_target = root
        .get("route")
        .and_then(|r| r.get("final"))
        .and_then(|v| v.as_str())
        .map(|t| if t.eq_ignore_ascii_case("direct") { "DIRECT".to_owned() } else { t.to_owned() })
        .unwrap_or_else(|| "DIRECT".to_owned());

    if let Some(route_rules) = root
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
    {
        for r in route_rules {
            let outbound = r
                .get("outbound")
                .and_then(|v| v.as_str())
                .map(|t| match t.to_ascii_lowercase().as_str() {
                    "direct" => "DIRECT".to_owned(),
                    "block" => "REJECT".to_owned(),
                    _ => t.to_owned(),
                })
                .unwrap_or_else(|| default_target.clone());
            for (json_key, rule_kind) in [
                ("domain", "DOMAIN"),
                ("domain_suffix", "DOMAIN-SUFFIX"),
                ("domain_keyword", "DOMAIN-KEYWORD"),
                ("domain_regex", "DOMAIN-REGEX"),
                ("ip_cidr", "IP-CIDR"),
                ("geoip", "GEOIP"),
            ] {
                if let Some(items) = r.get(json_key).and_then(|v| v.as_array()) {
                    for item in items {
                        if let Some(val) = item.as_str() {
                            rules.push(RawRule::Structured {
                                kind: rule_kind.to_owned(),
                                value: val.to_owned(),
                                target: outbound.clone(),
                                no_resolve: true,
                            });
                        }
                    }
                }
            }
        }
    }

    let external_controller = root
        .get("experimental")
        .and_then(|e| e.get("clash_api"))
        .and_then(|c| c.get("external_controller"))
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<SocketAddr>().ok());
    let secret = root
        .get("experimental")
        .and_then(|e| e.get("clash_api"))
        .and_then(|c| c.get("secret"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Ok(AppConfig {
        source_format: "sing-box-json".to_owned(),
        strict_routing: false,
        socks5,
        http_connect,
        redir: None,
        mixed,
        allow_lan,
        mode: RouteMode::Rule,
        log_level: "info".to_owned(),
        max_connections: 1024,
        external_controller,
        secret,
        authentication: Vec::new(),
        mmdb_path: None,
        dns: DnsConfig::default(),
        tun,
        proxies,
        proxy_groups,
        proxy_providers: BTreeMap::new(),
        rule_providers: BTreeMap::new(),
        rules,
        default_target,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn geodata_aliases_and_unknown_fields(){
        for yaml in ["dns: {geosite-path: explicit.dat}","dns: {geodata-path: explicit.dat}","geodata-path: explicit.dat"]{
            assert_eq!(parse_mihomo_yaml(yaml).unwrap().dns.geosite_path.as_deref(),Some("explicit.dat"));
        }
        let cfg=parse_mihomo_yaml("dns: {typo: true}").unwrap();
        assert!(cfg.warnings.iter().any(|w|w=="ignored unsupported dns field: typo"));
        assert!(parse_mihomo_yaml("strict-routing: true\ndns: {typo: true}").is_err());
    }
    use super::*;

    #[test]
    fn strict_mihomo_rejects_malformed_policy_objects() {
        let yaml = "strict-routing: true\nproxies:\n  - {name: Broken}\n";
        let err = load_config(Some(Path::new("config.yaml")), yaml).unwrap_err();
        assert!(err.to_string().contains("malformed proxy #1"), "{err}");
    }

    #[test]
    fn parses_mihomo_yaml_tolerantly() {
        let yaml = r#"
mixed-port: 7890
allow-lan: true
mode: rule
external-controller: 127.0.0.1:9090
secret: my-secret
unknown-clash-field: 123
proxies:
  - name: LocalSocks
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - LocalSocks
      - DIRECT
rules:
  - DOMAIN-SUFFIX,google.com,Proxy
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - MATCH,Proxy
"#;
        let cfg = load_config(Some(Path::new("config.yaml")), yaml).unwrap();
        assert_eq!(cfg.mixed, Some("0.0.0.0:7890".parse().unwrap()));
        assert_eq!(cfg.mode, RouteMode::Rule);
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxy_groups.len(), 1);
        assert_eq!(cfg.rules.len(), 3);
        assert_eq!(cfg.warnings.len(), 1);
    }

    #[test]
    fn parses_legacy_toml() {
        let toml = r#"
socks5 = "127.0.0.1:1080"
http_connect = "127.0.0.1:8080"
default_action = "direct"

[[rules]]
match = "domain_suffix"
value = "example.invalid"
action = "reject"
"#;
        let cfg = load_config(Some(Path::new("avenroute.example.toml")), toml).unwrap();
        assert_eq!(cfg.socks5, Some("127.0.0.1:1080".parse().unwrap()));
        assert_eq!(cfg.http_connect, Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(cfg.rules.len(), 1);
    }
}

#[test]
fn reject_invalid_ports_and_report_ignored_settings() {
    for value in ["99999", "-1", "'65536'", "1.5", "true", "[]", "'bad'"] {
        assert!(parse_mihomo_yaml(&format!("mixed-port: {value}")).is_err());
    }
    assert!(parse_singbox_json(r#"{"inbounds":[{"type":"mixed","listen_port":99999}]}"#).is_err());
    let cfg = parse_mihomo_yaml("mixed-port: '65535'\nmax-connections: 3\nlog-level: debug\ntun: {stack: system}").unwrap();
    assert_eq!(cfg.mixed.unwrap().port(), 65535);
    assert_eq!(cfg.max_connections, 3);
    for field in ["tun.stack", "log-level"] {
        assert!(cfg.warnings.iter().any(|w| w.contains(field)));
    }
}
