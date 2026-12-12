use super::*;
use crate::dns::domain_set::{DomainSet, GeoSite};
use std::path::Path;

#[derive(Default)]
pub(crate) struct Sites {
    cache: std::cell::RefCell<HashMap<String, Option<Arc<DomainSet>>>>,
    explicit: Option<GeoSite>,
    providers: HashMap<String, DomainSet>,
    fallback: Option<GeoSite>,
}

impl Sites {
    #[cfg(test)]
    pub(super) fn fixture(path:&Path)->Self {
        Self { fallback: Some(GeoSite::load(path).unwrap()), ..Self::default() }
    }
    pub(crate) fn load(
        cfg: &crate::config::AppConfig,
        base: Option<&Path>,
        sets: &HashMap<String, Vec<RawRule>>,
    ) -> Self {
        if !cfg
            .rules
            .iter()
            .any(|r| matches!(r,RawRule::Mihomo(s) if s.to_ascii_uppercase().contains("GEOSITE,")))
        {
            return Self::default();
        }
        let dir = base.unwrap_or(Path::new("."));
        let explicit = cfg.dns.geosite_path.as_ref().and_then(|p| {
            let path = dir.join(p);
            GeoSite::load(&if path.is_dir() {
                path.join("geosite.dat")
            } else {
                path
            })
            .map_err(|e| eprintln!("[warn] geosite: {e}"))
            .ok()
        });
        let mut providers = HashMap::new();
        for (name, p) in &cfg.rule_providers {
            if p.provider_type.eq_ignore_ascii_case("file")
                && p.behavior.as_deref() == Some("domain")
                && let Some(rules) = sets.get(name)
            {
                providers.insert(name.to_ascii_lowercase(), DomainSet::from_provider(rules));
            }
        }
        let fallback = GeoSite::load(&dir.join("geosite.dat")).ok();
        Self {
            cache: Default::default(),
            explicit,
            providers,
            fallback,
        }
    }
    #[cfg(test)]
    pub(super) fn check_cache(&self) {
        assert!(Arc::ptr_eq(&self.select("cn").unwrap(), &self.select("cn").unwrap()));
    }
    fn select(&self, code: &str) -> Option<Arc<DomainSet>> {
        self.cache.borrow_mut().entry(code.to_owned())
            .or_insert_with(|| self.build(code).map(Arc::new)).clone()
    }
    fn build(&self, code: &str) -> Option<DomainSet> {
        self.explicit
            .as_ref()
            .and_then(|db| db.select(code))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.providers
                    .get(&code.to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .cloned()
            })
            .or_else(|| {
                self.fallback
                    .as_ref()?
                    .select(code)
                    .filter(|s| !s.is_empty())
            })
    }
}

pub(super) enum Predicate {
    And(Vec<Self>),
    Or(Vec<Self>),
    Not(Box<Self>),
    Udp(bool),
    Port(u16),
    Net(IpNet, bool),
    Country(String, bool),
    Site(Arc<DomainSet>),
    Domain(String, bool),
    Keyword(String),
    Regex(Regex),
}
fn children(text: &str) -> Result<Vec<&str>, String> {
    let mut input = text
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or("expected ((subrule),...)")?
        .trim();
    let mut result = Vec::new();
    while !input.is_empty() {
        if !input.starts_with('(') {
            return Err(format!("expected (subrule) near {input}"));
        }
        let mut depth = 0;
        let mut end = None;
        let mut escaped = false;
        let mut class = false;
        for (i, ch) in input.char_indices() {
            if escaped {escaped=false;continue}
            if ch=='\\' {escaped=true;continue}
            if ch=='[' {class=true;}
            if ch==']' {class=false;}
            if class {continue}
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => (),
            }
        }
        let i = end.ok_or("unbalanced subrule parentheses")?;
        result.push(input[1..i].trim());
        input = input[i + 1..].trim();
        if input.is_empty() {
            break;
        }
        input = input
            .strip_prefix(',')
            .ok_or("expected comma between subrules")?
            .trim();
        if input.is_empty() {
            return Err("trailing comma".into());
        }
    }
    if result.is_empty() {
        return Err("no subrules".into());
    }
    Ok(result)
}
pub(super) fn private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
        IpAddr::V6(a) => a.is_unique_local() || a.is_loopback() || a.is_unicast_link_local(),
    }
}
impl Predicate {
    pub(super) fn parse(
        raw: &str,
        sites: &Sites,
        geo: &GeoIpDb,
        depth: usize,
    ) -> Result<Self, String> {
        if depth > 24 {
            return Err("nesting exceeds 24".into());
        }
        let (kind, value) = raw
            .split_once(',')
            .ok_or_else(|| format!("{raw}: missing operand"))?;
        let key = kind.trim().to_ascii_uppercase();
        let value = value.trim();
        if matches!(key.as_str(), "AND" | "OR" | "NOT") {
            let mut parts = children(value).map_err(|e|format!("{e}；请检查逻辑规则内正则的括号、转义与逗号"))?
                .into_iter()
                .map(|s| Self::parse(s, sites, geo, depth + 1).map_err(|e| format!("({s}): {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            return match key.as_str() {
                "NOT" if parts.len() == 1 => Ok(Self::Not(Box::new(parts.remove(0)))),
                "NOT" => Err("NOT requires exactly one child".into()),
                "AND" => Ok(Self::And(parts)),
                _ => Ok(Self::Or(parts)),
            };
        }
        let (v, resolve) = match value.rsplit_once(',') {
            Some((v, flag))
                if flag.trim().eq_ignore_ascii_case("no-resolve")
                    && matches!(key.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP") =>
            {
                (v.trim(), false)
            }
            _ => (value, true),
        };
        if v.is_empty() {
            return Err("empty operand".into());
        }
        match key.as_str() {
            "NETWORK" if v.eq_ignore_ascii_case("UDP") || v.eq_ignore_ascii_case("TCP") => {
                Ok(Self::Udp(v.eq_ignore_ascii_case("UDP")))
            }
            "DST-PORT" => v
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .map(Self::Port)
                .ok_or("invalid destination port".into()),
            "GEOSITE" => sites
                .select(v)
                .map(Self::Site)
                .ok_or_else(|| format!("缺少 geosite.dat 或分类 {v}")),
            "IP-CIDR" | "IP-CIDR6" => v
                .parse()
                .map(|n| Self::Net(n, resolve))
                .map_err(|_| "invalid CIDR".into()),
            "GEOIP" if !v.eq_ignore_ascii_case("private") && geo.loaded_path().is_none() => {
                Err("缺少 Country.mmdb，无法安全计算逻辑条件".into())
            }
            "GEOIP"
                if v.eq_ignore_ascii_case("private")
                    || (v.len() == 2 && v.bytes().all(|b| b.is_ascii_alphabetic())) =>
            {
                Ok(Self::Country(v.to_owned(), resolve))
            }
            "DOMAIN" | "DOMAIN-SUFFIX" => normalize_domain(v)
                .map(|s| Self::Domain(s, key == "DOMAIN-SUFFIX"))
                .ok_or("invalid domain (IDN requires Punycode)".into()),
            "DOMAIN-KEYWORD" => Ok(Self::Keyword(v.to_ascii_lowercase())),
            "DOMAIN-REGEX" => RegexBuilder::new(v)
                .size_limit(1 << 20)
                .build()
                .map(Self::Regex)
                .map_err(|e| e.to_string()),
            _ => Err(format!("unsupported predicate or invalid operand: {raw}")),
        }
    }
    pub(super) fn eval(
        &self,
        host: Option<&str>,
        port: u16,
        udp: bool,
        ips: Option<&[SocketAddr]>,
        geo: &GeoIpDb,
    ) -> Option<bool> {
        let test = |p: &Self| p.eval(host, port, udp, ips, geo);
        Some(match self {
            Self::And(parts) => {
                for p in parts {
                    if !test(p)? {
                        return Some(false);
                    }
                }
                true
            }
            Self::Or(parts) => {
                for p in parts {
                    if test(p)? {
                        return Some(true);
                    }
                }
                false
            }
            Self::Not(p) => !test(p)?,
            Self::Udp(expected) => udp == *expected,
            Self::Port(n) => port == *n,
            Self::Net(_, true) | Self::Country(_, true) if ips.is_none() => return None,
            Self::Net(net, _) => ips
                .unwrap_or_default()
                .iter()
                .any(|a| net.contains(&a.ip().to_canonical())),
            Self::Country(code, _) => ips.unwrap_or_default().iter().any(|a| {
                if code.eq_ignore_ascii_case("private") {
                    private(a.ip())
                } else {
                    geo.lookup_country(a.ip().to_canonical())
                        .is_some_and(|s| s.eq_ignore_ascii_case(code))
                }
            }),
            Self::Site(set) => host.is_some_and(|h| set.matches(h)),
            Self::Domain(d, suffix) => host.is_some_and(|h| {
                h == d || (*suffix && h.strip_suffix(d).is_some_and(|s| s.ends_with('.')))
            }),
            Self::Keyword(s) => host.is_some_and(|h| h.contains(s)),
            Self::Regex(r) => host.is_some_and(|h| r.is_match(h)),
        })
    }
}

#[test]
fn logical_regex_boundaries() {
    let p=r"((DOMAIN-REGEX,^a(b|c)[)]\(x{1,2}$),(DST-PORT,443))";
    assert_eq!(children(p).unwrap(),[r"DOMAIN-REGEX,^a(b|c)[)]\(x{1,2}$","DST-PORT,443"]);
    assert!(children("((DOMAIN-REGEX,^(x))").is_err());
}
