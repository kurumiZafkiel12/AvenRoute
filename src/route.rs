use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};

use crate::config::{RawRule, RouteMode, strict_policy_error};
use crate::geoip::GeoIpDb;
use crate::outbound::OutboundManager;
use crate::outbound::tls::BoxStream;

#[derive(Debug, Clone)]
enum Host {
    Ip(IpAddr),
    Domain { name: String, absolute: bool },
}

#[derive(Debug, Clone)]
pub struct Target {
    host: Host,
    port: u16,
}

impl Target {
    pub fn new(host: &str, port: u16) -> io::Result<Self> {
        if port == 0 {
            return Err(invalid_target());
        }
        let host = match host.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip.to_canonical()),
            Err(_) => Host::Domain {
                name: normalize_domain(host).ok_or_else(invalid_target)?,
                absolute: host.ends_with('.'),
            },
        };
        Ok(Self { host, port })
    }

    pub fn from_authority(authority: &str) -> io::Result<Self> {
        let (host, port) = authority.rsplit_once(':').ok_or_else(invalid_target)?;
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_target());
        }
        let port = port.parse().map_err(|_| invalid_target())?;
        if let Some(ip) = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        {
            let ip: std::net::Ipv6Addr = ip.parse().map_err(|_| invalid_target())?;
            return Self::new(&ip.to_string(), port);
        }
        if host.contains(':') {
            return Err(invalid_target());
        }
        Self::new(host, port)
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match &self.host {
            Host::Ip(ip) => Some(*ip),
            Host::Domain { .. } => None,
        }
    }

    pub fn domain_name(&self) -> Option<&str> {
        match &self.host {
            Host::Ip(_) => None,
            Host::Domain { name, .. } => Some(name.as_str()),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn host_str(&self) -> String {
        match &self.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain { name, .. } => name.clone(),
        }
    }

    pub fn dns_name(&self) -> String {
        match &self.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain { name, absolute } => {
                if *absolute {
                    format!("{name}.")
                } else {
                    name.clone()
                }
            }
        }
    }

    pub fn authority(&self) -> String {
        match &self.host {
            Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{}", self.port),
            Host::Ip(IpAddr::V4(v4)) => format!("{v4}:{}", self.port),
            Host::Domain { name, .. } => format!("{name}:{}", self.port),
        }
    }
}

fn invalid_target() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid proxy target")
}

pub fn normalize_domain(value: &str) -> Option<String> {
    let value = value.trim().strip_suffix('.').unwrap_or(value.trim());
    if value.is_empty()
        || value.len() > 253
        || !value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

// --- High-performance Domain Suffix Trie ---

#[derive(Default)]
struct SuffixTrieNode {
    children: HashMap<String, SuffixTrieNode>,
    target: Option<String>,
}

#[derive(Default)]
struct SuffixTrie {
    root: SuffixTrieNode,
}

impl SuffixTrie {
    fn insert(&mut self, domain: &str, target: String) {
        let mut node = &mut self.root;
        for label in domain.rsplit('.') {
            node = node.children.entry(label.to_owned()).or_default();
        }
        // First rule wins semantics
        if node.target.is_none() {
            node.target = Some(target);
        }
    }

    fn find(&self, host: &str) -> Option<&str> {
        let mut node = &self.root;
        let mut matched: Option<&str> = None;
        for label in host.rsplit('.') {
            match node.children.get(label) {
                Some(child) => {
                    node = child;
                    if let Some(t) = node.target.as_deref() {
                        matched = Some(t);
                    }
                }
                None => break,
            }
        }
        matched
    }
}

mod predicate;
pub(crate) use predicate::Sites;
use predicate::Predicate;

enum RuleStage {
    Condition(Predicate,String),
    DomainExact(HashMap<String, String>),
    DomainSuffix(SuffixTrie),
    DomainKeyword { keyword: String, target: String },
    DomainRegex { pattern: Regex, target: String },
    IpCidr { net: IpNet, target: String, no_resolve: bool },
    GeoIp { country: String, target: String, no_resolve: bool },
    DstPort { port: u16, target: String },
    Match { target: String },
}

#[derive(Clone)]
pub struct RuleSummary {
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}

pub struct Router {
    stages: Vec<RuleStage>,
    records: Vec<Value>,
    indices: Vec<usize>,
    default_target: String,
    global_target: String,
    mode: RwLock<RouteMode>,
    strict_routing: bool,
    outbounds: Arc<OutboundManager>,
    geoip: Arc<GeoIpDb>,
    pub warnings: Vec<String>,
}

impl Router {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        raw_rules: Vec<RawRule>,
        rule_sets: &HashMap<String, Vec<RawRule>>,
        default_target: String,
        global_target: String,
        mode: RouteMode,
        outbounds: Arc<OutboundManager>,
        geoip: Arc<GeoIpDb>,
        strict_routing: bool,
        sites: Sites,
    ) -> io::Result<Self> {
        let mut stages: Vec<RuleStage> = Vec::new();
        let mut summaries: Vec<RuleSummary> = Vec::new();
        let mut warnings = Vec::new();

        let outbounds_snapshot = if strict_routing {
            if let Some(warning) = outbounds.warnings.first() {
                return Err(strict_policy_error(warning));
            }
            Some(outbounds.snapshot_proxies())
        } else {
            None
        };
        let validate_target = |name: &str| {
            if let Some(snapshot) = &outbounds_snapshot
                && !name.eq_ignore_ascii_case("DIRECT")
                && !name.eq_ignore_ascii_case("REJECT")
                && snapshot["proxies"].get(name).is_none()
            {
                return Err(strict_policy_error(format!("unknown outbound `{name}`")));
            }
            Ok(())
        };
        validate_target(&default_target)?;
        validate_target(&global_target)?;
        let mut records = Vec::new();
        let mut indices = Vec::new();
        for (index, raw) in raw_rules.into_iter().enumerate() {
            let first_summary = summaries.len();
            let before = warnings.len();
            let line = match &raw {
                RawRule::Mihomo(s) => s.clone(),
                RawRule::Structured{kind,value,target,..} => format!("{kind},{value},{target}"),
            };
            let kind = line.split(',').next().unwrap_or("").trim().to_ascii_uppercase();
            let mut compiled = Vec::new();
            if matches!(kind.as_str(),"GEOSITE"|"AND"|"OR"|"NOT"|"NETWORK") {
                let result = line.rsplit_once(',').ok_or_else(||"missing target".to_owned()).and_then(|(expr,name)|{
                    if name.trim().is_empty(){return Err("empty target".into())}
                    Predicate::parse(expr,&sites,&geoip,0).map(|p|(p,name.trim().to_owned(),expr))
                });
                match result {
                    Ok((p,name,expr))=>{
                        summaries.push(RuleSummary{rule_type:kind.clone(),payload:expr.split_once(',').unwrap().1.to_owned(),proxy:name.clone()});
                        compiled.push(RuleStage::Condition(p,name));
                    }
                    Err(reason)=>warnings.push(format!("rule #{} {kind}: {reason}",index+1))
                }
            } else {
                compile_raw_rule(raw,None,rule_sets,&mut compiled,&mut summaries,&mut warnings,strict_routing);
            }
            let reason = if compiled.is_empty(){
                Some(warnings.get(before).cloned().unwrap_or_else(||format!("{kind}: no usable matches")))
            }else{None};
            let summary=summaries.get(first_summary);
            records.push(json!({
                "index":index+1, "raw":line, "active":reason.is_none(), "reason":reason,
                "type":summary.map_or(kind.as_str(),|s|s.rule_type.as_str()),
                "payload":summary.map_or("",|s|s.payload.as_str()),
                "proxy":summary.map_or("",|s|s.proxy.as_str())
            }));
            indices.resize(stages.len()+compiled.len(),index+1);
            stages.extend(compiled);
            if strict_routing {
                if let Some(warning) = warnings.first() {
                    return Err(strict_policy_error(format!("rule #{}: {warning}", index + 1)));
                }
                for summary in &summaries[first_summary..] {
                    validate_target(&summary.proxy)?;
                }
            }
        }
        if strict_routing && geoip.loaded_path().is_none()
            && stages.iter().any(|stage| matches!(stage, RuleStage::GeoIp { .. }))
        {
            return Err(strict_policy_error("GEOIP rules require a loaded GeoIP database"));
        }

        Ok(Self {
            stages,
            records, indices,
            default_target,
            global_target,
            mode: RwLock::new(mode),
            strict_routing,
            outbounds,
            geoip,
            warnings,
        })
    }

    pub fn strict_routing(&self) -> bool {
        self.strict_routing
    }

    pub fn mode(&self) -> RouteMode {
        self.mode.read().map(|m| *m).unwrap_or(RouteMode::Rule)
    }

    pub fn set_mode(&self, mode: RouteMode) {
        if let Ok(mut guard) = self.mode.write() {
            *guard = mode;
        }
    }

    pub fn outbounds(&self) -> &Arc<OutboundManager> {
        &self.outbounds
    }

    pub fn snapshot_rules(&self) -> Value {
        let mut reasons=std::collections::BTreeMap::new();
        let mut inactive=0;
        for row in &self.records {
            if let Some(reason)=row["reason"].as_str(){
                inactive+=1;
                let group=if reason.contains("缺少 geosite.dat"){"缺少 geosite.dat 或分类"}else if reason.contains("缺少 Country.mmdb"){"缺少 Country.mmdb"}else{reason};
                *reasons.entry(group).or_insert(0usize)+=1;
            }
        }
        json!({"rules":self.records,"total":self.records.len(),"active":self.records.len()-inactive,"inactive":inactive,"reasons":reasons})
    }

    pub async fn diagnose(&self,target:&Target,udp:bool)->Value {
        let mut index=0;
        let (name,_,_)=self.evaluate(target,None,udp,&mut index).await;
        json!({"index":index,"target":name,"mode":self.mode().as_str()})
    }

    pub async fn decide_udp(&self,target:&Target)->(String,Target,Option<Vec<SocketAddr>>){
        self.evaluate(target,None,true,&mut 0).await
    }

    /// Evaluate routing rules and return (outbound_name, effective_target, resolved_direct_addrs).
    pub async fn decide(&self, target: &Target) -> (String, Target, Option<Vec<SocketAddr>>) {
        self.decide_with_domain(target, None).await
    }

    // TLS SNI and HTTP Host inform domain rules while keeping the original destination IP.
    pub(crate) async fn decide_with_domain(
        &self,
        target: &Target,
        sniffed: Option<&Target>,
    ) -> (String, Target, Option<Vec<SocketAddr>>) {
        self.evaluate(target,sniffed,false,&mut 0).await
    }

    async fn evaluate(&self,target:&Target,sniffed:Option<&Target>,udp:bool,index:&mut usize)
        -> (String,Target,Option<Vec<SocketAddr>>) {
        // Fake-IP reverse lookup: restore original domain name if client dialed a Fake-IP
        let effective_target = if let Some(ip) = target.ip()
            && let Some(real_domain) = self.outbounds.dns().lookup_fake_ip(ip)
            && let Ok(restored) = Target::new(&real_domain, target.port())
        {
            restored
        } else {
            target.clone()
        };

        match self.mode() {
            RouteMode::Direct => return ("DIRECT".to_owned(), effective_target, None),
            RouteMode::Global => return (self.global_target.clone(), effective_target, None),
            RouteMode::Rule => {}
        }

        let host = effective_target
            .domain_name()
            .or_else(|| sniffed.and_then(Target::domain_name));
        let port = effective_target.port();
        let mut cached_ips: Option<Vec<SocketAddr>> = effective_target
            .ip()
            .map(|ip| vec![SocketAddr::new(ip, port)]);

        for (number,stage) in self.stages.iter().enumerate() {
            *index=self.indices[number];
            match stage {
                RuleStage::Condition(predicate,name) => {
                    let mut result=predicate.eval(host,port,udp,cached_ips.as_deref(),&self.geoip);
                    if result.is_none(){
                        let resolved=self.outbounds.dns().resolve(&effective_target.dns_name(),port).await.unwrap_or_default();
                        cached_ips=Some(resolved);
                        result=predicate.eval(host,port,udp,cached_ips.as_deref(),&self.geoip);
                    }
                    if result==Some(true){return (name.clone(),effective_target,cached_ips)}
                }
                RuleStage::DomainExact(map) => {
                    if let Some(h) = host
                        && let Some(t) = map.get(h)
                    {
                        return (t.clone(), effective_target, cached_ips);
                    }
                }
                RuleStage::DomainSuffix(trie) => {
                    if let Some(h) = host
                        && let Some(t) = trie.find(h)
                    {
                        return (t.to_owned(), effective_target, cached_ips);
                    }
                }
                RuleStage::DomainKeyword { keyword, target: t } => {
                    if let Some(h) = host
                        && h.contains(keyword.as_str())
                    {
                        return (t.clone(), effective_target, cached_ips);
                    }
                }
                RuleStage::DomainRegex { pattern, target: t } => {
                    if host.is_some_and(|name| pattern.is_match(name)) {
                        return (t.clone(), effective_target, cached_ips);
                    }
                }
                RuleStage::DstPort {
                    port: rule_port,
                    target: t,
                } => {
                    if port == *rule_port {
                        return (t.clone(), effective_target, cached_ips);
                    }
                }
                RuleStage::IpCidr {
                    net,
                    target: t,
                    no_resolve,
                } => {
                    if cached_ips.is_none() {
                        if *no_resolve {
                            continue;
                        }
                        if let Ok(addrs) = self
                            .outbounds
                            .dns()
                            .resolve(&effective_target.dns_name(), port)
                            .await
                        {
                            cached_ips = Some(addrs);
                        }
                    }
                    if let Some(addrs) = &cached_ips
                        && addrs
                            .iter()
                            .any(|a| net.contains(&a.ip().to_canonical()))
                    {
                        return (t.clone(), effective_target, cached_ips);
                    }
                }
                RuleStage::GeoIp {
                    country,
                    target: t,
                    no_resolve,
                } => {
                    if cached_ips.is_none() {
                        if *no_resolve {
                            continue;
                        }
                        if let Ok(addrs) = self
                            .outbounds
                            .dns()
                            .resolve(&effective_target.dns_name(), port)
                            .await
                        {
                            cached_ips = Some(addrs);
                        }
                    }
                    if let Some(addrs) = &cached_ips
                        && addrs.iter().any(|a| {
                            if country=="PRIVATE" { return predicate::private(a.ip()); }
                            self.geoip
                                .lookup_country(a.ip().to_canonical())
                                .is_some_and(|c| c.eq_ignore_ascii_case(country))
                        })
                    {
                        return (t.clone(), effective_target, cached_ips);
                    }
                }
                RuleStage::Match { target: t } => {
                    return (t.clone(), effective_target, cached_ips);
                }
            }
        }

        *index=0;
        (self.default_target.clone(), effective_target, cached_ips)
    }

    pub async fn connect(&self, target: &Target) -> io::Result<(BoxStream, String)> {
        let (outbound_name, effective_target, _resolved) = self.decide(target).await;
        if self.outbounds.is_reject(&outbound_name) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "rejected by routing rules",
            ));
        }
        let stream = self
            .outbounds
            .connect(&outbound_name, &effective_target)
            .await?;
        Ok((stream, outbound_name))
    }
}

fn compile_raw_rule(
    raw: RawRule,
    override_target: Option<&str>,
    rule_sets: &HashMap<String, Vec<RawRule>>,
    stages: &mut Vec<RuleStage>,
    summaries: &mut Vec<RuleSummary>,
    warnings: &mut Vec<String>,
    strict: bool,
) {
    let (kind, value, target, no_resolve) = match raw {
        RawRule::Structured {
            kind,
            value,
            target,
            no_resolve,
        } => {
            let final_target = override_target.unwrap_or(&target).to_owned();
            (kind.to_ascii_uppercase(), value, final_target, no_resolve)
        }
        RawRule::Mihomo(line) => {
            let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
            if parts.is_empty() || parts[0].is_empty() {
                if strict {
                    warnings.push("empty rule type".to_owned());
                }
                return;
            }
            let kind = parts[0].to_ascii_uppercase();
            if kind == "DOMAIN-REGEX" {
                let Some((_, rest)) = line.split_once(',') else {
                    warnings.push("ignored malformed DOMAIN-REGEX rule".to_owned());
                    return;
                };
                let Some((pattern, target)) = rest.rsplit_once(',') else {
                    warnings.push("ignored malformed DOMAIN-REGEX rule".to_owned());
                    return;
                };
                (kind, pattern.trim().to_owned(), override_target.unwrap_or(target.trim()).to_owned(), false)
            } else if kind == "MATCH" || kind == "FINAL" {
                if strict && (parts.len() != 2 || parts[1].is_empty()) {
                    warnings.push(format!("{kind} requires exactly one outbound target"));
                    return;
                }
                let target = parts
                    .get(1)
                    .copied()
                    .unwrap_or("DIRECT")
                    .to_owned();
                (kind, String::new(), target, false)
            } else if parts.len() >= 3 {
                if strict && (parts[1].is_empty() || parts[2].is_empty()
                    || (parts.len() > 3 && !(parts.len() == 4
                        && allows_no_resolve(&kind)
                        && parts[3].eq_ignore_ascii_case("no-resolve"))))
                {
                    warnings.push(format!("malformed {kind} rule: empty field or unsupported modifier"));
                    return;
                }
                let no_resolve = parts
                    .iter()
                    .skip(3)
                    .any(|flag| flag.eq_ignore_ascii_case("no-resolve"));
                (
                    kind,
                    parts[1].to_owned(),
                    override_target.unwrap_or(parts[2]).to_owned(),
                    no_resolve,
                )
            } else {
                warnings.push(format!("ignored malformed rule `{line}`"));
                return;
            }
        }
    };

    match kind.as_str() {
        "RULE-SET" if override_target.is_some() => {
            warnings.push("nested RULE-SET is unsupported".to_owned());
        }
        "RULE-SET" => {
            if let Some(provider_rules) = rule_sets.get(&value) {
                summaries.push(RuleSummary {
                    rule_type: "RuleSet".to_owned(),
                    payload: value.clone(),
                    proxy: target.clone(),
                });
                for pr in provider_rules {
                    compile_raw_rule(
                        pr.clone(),
                        Some(&target),
                        rule_sets,
                        stages,
                        &mut Vec::new(), // Don't bloat /rules summary with 50k expanded lines
                        warnings,
                        strict,
                    );
                    if strict && let Some(warning) = warnings.last_mut() {
                        *warning = format!("rule-provider `{value}`: {warning}");
                        return;
                    }
                }
            } else {
                warnings.push(format!("rule references unknown rule-provider `{value}`"));
            }
        }
        "DOMAIN" => {
            if let Some(norm) = normalize_domain(&value) {
                summaries.push(RuleSummary {
                    rule_type: "Domain".to_owned(),
                    payload: norm.clone(),
                    proxy: target.clone(),
                });
                if let Some(RuleStage::DomainExact(map)) = stages.last_mut() {
                    map.entry(norm).or_insert(target);
                } else {
                    let mut map = HashMap::new();
                    map.insert(norm, target);
                    stages.push(RuleStage::DomainExact(map));
                }
            } else {
                warnings.push(format!("invalid DOMAIN rule value `{value}`"));
            }
        }
        "DOMAIN-SUFFIX" => {
            if let Some(norm) = normalize_domain(&value) {
                summaries.push(RuleSummary {
                    rule_type: "DomainSuffix".to_owned(),
                    payload: norm.clone(),
                    proxy: target.clone(),
                });
                if let Some(RuleStage::DomainSuffix(trie)) = stages.last_mut() {
                    trie.insert(&norm, target);
                } else {
                    let mut trie = SuffixTrie::default();
                    trie.insert(&norm, target);
                    stages.push(RuleStage::DomainSuffix(trie));
                }
            } else {
                warnings.push(format!("invalid DOMAIN-SUFFIX rule value `{value}`"));
            }
        }
        "DOMAIN-KEYWORD" => {
            let kw = value.trim().to_ascii_lowercase();
            if !kw.is_empty() {
                summaries.push(RuleSummary {
                    rule_type: "DomainKeyword".to_owned(),
                    payload: kw.clone(),
                    proxy: target.clone(),
                });
                stages.push(RuleStage::DomainKeyword {
                    keyword: kw,
                    target,
                });
            }
        }
        "DOMAIN-REGEX" => {
            if value.is_empty() || value.len() > 4096 || target.is_empty() {
                warnings.push("ignored empty or oversized DOMAIN-REGEX rule".to_owned());
                return;
            }
            match RegexBuilder::new(&value).size_limit(1024 * 1024).build() {
                Ok(pattern) => {
                    summaries.push(RuleSummary {
                        rule_type: "DomainRegex".to_owned(),
                        payload: value,
                        proxy: target.clone(),
                    });
                    stages.push(RuleStage::DomainRegex { pattern, target });
                }
                Err(_) => warnings.push(format!("invalid DOMAIN-REGEX pattern `{value}`")),
            }
        }
        "IP-CIDR" | "IP-CIDR6" => match value.trim().parse::<IpNet>() {
            Ok(net) => {
                summaries.push(RuleSummary {
                    rule_type: kind,
                    payload: net.to_string(),
                    proxy: target.clone(),
                });
                stages.push(RuleStage::IpCidr {
                    net,
                    target,
                    no_resolve,
                });
            }
            Err(_) => warnings.push(format!("invalid IP-CIDR rule value `{value}`")),
        },
        "GEOIP" => {
            let code = value.trim().to_ascii_uppercase();
            if strict && (code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase())) {
                warnings.push(format!("unsupported GEOIP country code `{value}`"));
                return;
            }
            if !code.is_empty() {
                summaries.push(RuleSummary {
                    rule_type: "GeoIP".to_owned(),
                    payload: code.clone(),
                    proxy: target.clone(),
                });
                stages.push(RuleStage::GeoIp {
                    country: code,
                    target,
                    no_resolve,
                });
            }
        }
        "DST-PORT" => match value.trim().parse::<u16>() {
            Ok(0) if strict => warnings.push("DST-PORT must be nonzero".to_owned()),
            Ok(port) => {
                summaries.push(RuleSummary {
                    rule_type: "DstPort".to_owned(),
                    payload: port.to_string(),
                    proxy: target.clone(),
                });
                stages.push(RuleStage::DstPort { port, target });
            }
            Err(_) => warnings.push(format!("invalid DST-PORT rule value `{value}`")),
        },
        "MATCH" | "FINAL" => {
            summaries.push(RuleSummary {
                rule_type: "Match".to_owned(),
                payload: String::new(),
                proxy: target.clone(),
            });
            stages.push(RuleStage::Match { target });
        }
        other => {
            warnings.push(format!("ignored unsupported rule type `{other}`"));
        }
    }
}

pub(crate) fn allows_no_resolve(kind: &str) -> bool {
    matches!(kind, "IP-CIDR" | "IP-CIDR6" | "GEOIP")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DnsConfig;
    use crate::dns::DnsResolver;

    #[tokio::test]
    async fn geosite_and_nested_rules() {
        let dir=std::env::temp_dir().join(format!("sites-{}",rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let file=dir.join("geosite.dat");
        std::fs::write(&file,b"\x0a\x14\x0a\x02CN\x12\x0e\x08\x02\x12\x0abaidu.test").unwrap();
        let dns=Arc::new(DnsResolver::new(&DnsConfig::default()));
        let out=Arc::new(OutboundManager::new(vec![],&HashMap::new(),vec![],dns,vec![]));
        let rules=vec![
            RawRule::Mihomo("GEOSITE,cn,DIRECT".into()),
            RawRule::Mihomo("AND,((NETWORK,UDP),(OR,((DST-PORT,443),(NOT,((DST-PORT,80)))))),REJECT".into()),
            RawRule::Mihomo("MATCH,Proxy".into())];
        let make=|sites| Router::new(rules.clone(),&HashMap::new(),"DIRECT".into(),"DIRECT".into(),RouteMode::Rule,out.clone(),Arc::new(GeoIpDb::load(None,None)),false,sites).unwrap();
        let router=make(Sites::fixture(&file));
        let host=Target::new("www.baidu.test",443).unwrap();
        assert_eq!(router.decide(&host).await.0,"DIRECT");
        let other=Target::new("unknown.invalid",443).unwrap();
        assert_eq!(router.decide(&other).await.0,"Proxy");
        assert_eq!(router.decide_udp(&other).await.0,"REJECT");
        let missing=make(Sites::default());
        assert_eq!(missing.snapshot_rules()["inactive"],1);
        assert_eq!(missing.diagnose(&host,false).await["index"],3);
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn mihomo_rules_order_and_no_resolve() {
        let dns = Arc::new(DnsResolver::new(&DnsConfig::default()));
        let outbounds = Arc::new(OutboundManager::new(
            vec![],
            &HashMap::new(),
            vec![],
            dns,
            vec![],
        ));
        let geoip = Arc::new(GeoIpDb::load(None, None));
        let rules = vec![
            RawRule::Mihomo("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_owned()),
            RawRule::Mihomo("DOMAIN-SUFFIX,google.com,Proxy".to_owned()),
            RawRule::Mihomo("DOMAIN-KEYWORD,openai,Proxy".to_owned()),
            RawRule::Mihomo("DOMAIN,abc.example.com,Exact".to_owned()),
            RawRule::Mihomo(r"DOMAIN-REGEX,^[a-z]{2,4}\.example\.com$,Regex".to_owned()),
            RawRule::Mihomo("DOMAIN-REGEX,[,Invalid".to_owned()),
            RawRule::Mihomo("DST-PORT,8443,REJECT".to_owned()),
            RawRule::Mihomo("MATCH,DIRECT".to_owned()),
        ];
        let router = Router::new(
            rules,
            &HashMap::new(),
            "DIRECT".to_owned(),
            "DIRECT".to_owned(),
            RouteMode::Rule,
            outbounds,
            geoip,
            false, Sites::default(),
        ).unwrap();

        let (out1, _, _) = router
            .decide(&Target::new("mail.google.com", 443).unwrap())
            .await;
        assert_eq!(out1, "Proxy");

        let (out2, _, _) = router
            .decide(&Target::new("api.openai.com", 443).unwrap())
            .await;
        assert_eq!(out2, "Proxy");

        let (out3, _, _) = router
            .decide(&Target::new("example.com", 8443).unwrap())
            .await;
        assert_eq!(out3, "REJECT");

        let (out, _, resolved) = router.decide(&Target::new("ZZ.Example.COM.", 8443).unwrap()).await;
        assert_eq!(out, "Regex");
        assert!(resolved.is_none());
        let (out, _, _) = router.decide(&Target::new("abc.example.com", 8443).unwrap()).await;
        assert_eq!(out, "Exact");
        assert!(router.warnings.iter().any(|warning| warning.contains("invalid DOMAIN-REGEX")));
        let (out4, _, _) = router
            .decide(&Target::new("192.168.1.5", 80).unwrap())
            .await;
        assert_eq!(out4, "DIRECT");
    }
}
