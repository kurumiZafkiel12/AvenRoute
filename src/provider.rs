use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::config::{ProxyConfig, ProxyProviderConfig, RawRule, RuleProviderConfig};

const PROVIDER_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Deserialize)]
struct RuleProviderPayload {
    #[serde(default)]
    payload: Vec<String>,
}

pub struct LoadedProviders {
    pub proxy_sets: HashMap<String, Vec<ProxyConfig>>,
    pub rule_sets: HashMap<String, Vec<RawRule>>,
    pub warnings: Vec<String>,
}

pub async fn load_all_providers(
    proxy_providers: &BTreeMap<String, ProxyProviderConfig>,
    rule_providers: &BTreeMap<String, RuleProviderConfig>,
    base_dir: Option<&Path>,
) -> LoadedProviders {
    let client = reqwest::Client::builder()
        .timeout(PROVIDER_TIMEOUT)
        .user_agent("AvenRoute/0.1.1 (Mihomo/sing-box compatible)")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut proxy_sets = HashMap::new();
    let mut rule_sets = HashMap::new();
    let mut warnings = Vec::new();

    for (name, cfg) in proxy_providers {
        match fetch_provider_content(
            &client,
            &cfg.provider_type,
            cfg.url.as_deref(),
            cfg.path.as_deref(),
            base_dir,
        )
        .await
        {
            Ok(content) => match parse_proxy_provider(&content, cfg.filter.as_deref()) {
                Ok(proxies) => {
                    proxy_sets.insert(name.clone(), proxies);
                }
                Err(err) => warnings.push(format!("proxy-provider `{name}` parse error: {err}")),
            },
            Err(err) => warnings.push(format!("proxy-provider `{name}` load error: {err}")),
        }
    }

    for (name, cfg) in rule_providers {
        match fetch_provider_content(
            &client,
            &cfg.provider_type,
            cfg.url.as_deref(),
            cfg.path.as_deref(),
            base_dir,
        )
        .await
        {
            Ok(content) => {
                let behavior = cfg.behavior.as_deref().unwrap_or("classical");
                let rules = parse_rule_provider(&content, behavior);
                rule_sets.insert(name.clone(), rules);
            }
            Err(err) => warnings.push(format!("rule-provider `{name}` load error: {err}")),
        }
    }

    LoadedProviders {
        proxy_sets,
        rule_sets,
        warnings,
    }
}

async fn fetch_provider_content(
    client: &reqwest::Client,
    provider_type: &str,
    url: Option<&str>,
    path: Option<&str>,
    base_dir: Option<&Path>,
) -> io::Result<String> {
    let resolved_path = path.map(|p| resolve_path(p, base_dir));

    if provider_type.eq_ignore_ascii_case("file") {
        let file_path = resolved_path.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "file provider missing `path`")
        })?;
        return fs::read_to_string(file_path);
    }

    if provider_type.eq_ignore_ascii_case("http") {
        if let Some(url) = url {
            match client.get(url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(text) = resp.text().await {
                        if let Some(cache_path) = &resolved_path {
                            if let Some(parent) = cache_path.parent() {
                                let _ = fs::create_dir_all(parent);
                            }
                            let _ = fs::write(cache_path, &text);
                        }
                        return Ok(text);
                    }
                }
                _ => {}
            }
        }
        // Fallback to local cached file if remote fetch failed
        if let Some(cache_path) = resolved_path
            && cache_path.is_file()
        {
            return fs::read_to_string(cache_path);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "failed to fetch HTTP provider and no cache available",
        ));
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("unsupported provider type `{provider_type}`"),
    ))
}

fn resolve_path(raw: &str, base_dir: Option<&Path>) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else if let Some(dir) = base_dir {
        dir.join(p)
    } else {
        p
    }
}

fn parse_proxy_provider(content: &str, filter: Option<&str>) -> io::Result<Vec<ProxyConfig>> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let doc: serde_yaml::Value = serde_yaml::from_str(content).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid proxy-provider YAML: {e}"),
        )
    })?;

    let raw_items: Vec<serde_yaml::Value> = if let Some(seq) = doc
        .as_mapping()
        .and_then(|m| m.get(serde_yaml::Value::String("proxies".into())))
        .and_then(serde_yaml::Value::as_sequence)
    {
        seq.clone()
    } else if let Some(seq) = doc.as_sequence() {
        seq.clone()
    } else {
        Vec::new()
    };

    let mut proxies = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        if let Ok(p) = serde_yaml::from_value::<ProxyConfig>(item) {
            proxies.push(p);
        }
    }
    if proxies.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected YAML with `proxies:` or list of proxy objects",
        ));
    }

    if let Some(filter) = filter.filter(|f| !f.trim().is_empty()) {
        let keywords: Vec<String> = filter
            .split('|')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !keywords.is_empty() {
            proxies.retain(|p| {
                let lower = p.name.to_ascii_lowercase();
                keywords.iter().any(|k| lower.contains(k))
            });
        }
    }

    Ok(proxies)
}

pub fn parse_rule_provider(content: &str, behavior: &str) -> Vec<RawRule> {
    let entries: Vec<String> = if let Ok(payload) =
        serde_yaml::from_str::<RuleProviderPayload>(content)
        && !payload.payload.is_empty()
    {
        payload.payload
    } else {
        content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("payload:"))
            .map(|l| l.trim_start_matches('-').trim().trim_matches('\'').trim_matches('"').to_owned())
            .collect()
    };

    let mut rules = Vec::new();
    for entry in entries {
        match behavior.to_ascii_lowercase().as_str() {
            "domain" => {
                if let Some(suffix) = entry.strip_prefix("+.").or_else(|| entry.strip_prefix('.')) {
                    rules.push(RawRule::Structured {
                        kind: "DOMAIN-SUFFIX".to_owned(),
                        value: suffix.to_owned(),
                        target: String::new(),
                        no_resolve: true,
                    });
                } else {
                    rules.push(RawRule::Structured {
                        kind: "DOMAIN".to_owned(),
                        value: entry,
                        target: String::new(),
                        no_resolve: true,
                    });
                }
            }
            "ipcidr" => {
                rules.push(RawRule::Structured {
                    kind: "IP-CIDR".to_owned(),
                    value: entry,
                    target: String::new(),
                    no_resolve: false,
                });
            }
            _ => {
                // Classical regex syntax can include commas in quantifiers.
                if let Some((kind, value)) = entry.split_once(',')
                    && kind.trim().eq_ignore_ascii_case("DOMAIN-REGEX")
                {
                    rules.push(RawRule::Structured {
                        kind: "DOMAIN-REGEX".to_owned(),
                        value: value.trim().to_owned(),
                        target: String::new(),
                        no_resolve: true,
                    });
                    continue;
                }
                let parts: Vec<&str> = entry.split(',').map(|s| s.trim()).collect();
                if parts.len() >= 2 {
                    let no_resolve = parts
                        .iter()
                        .skip(2)
                        .any(|p| p.eq_ignore_ascii_case("no-resolve"));
                    rules.push(RawRule::Structured {
                        kind: parts[0].to_ascii_uppercase(),
                        value: parts[1].to_owned(),
                        target: String::new(),
                        no_resolve,
                    });
                }
            }
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_domain_and_ipcidr_rule_providers() {
        let domain_yaml = "payload:\n  - '+.google.com'\n  - 'github.com'\n";
        let rules = parse_rule_provider(domain_yaml, "domain");
        assert_eq!(rules.len(), 2);

        let cidr_text = "# comment\n192.168.0.0/16\n10.0.0.0/8\n";
        let cidr_rules = parse_rule_provider(cidr_text, "ipcidr");
        assert_eq!(cidr_rules.len(), 2);

        let regex_rules = parse_rule_provider(
            "payload:\n  - 'DOMAIN-REGEX,^[a-z]{2,4}[.]example[.]com$'\n",
            "classical",
        );
        assert!(matches!(&regex_rules[..], [RawRule::Structured { kind, value, .. }]
            if kind == "DOMAIN-REGEX" && value == "^[a-z]{2,4}[.]example[.]com$"));
    }
}
