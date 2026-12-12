use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::OwnedSemaphorePermit;

use crate::config::{ProxyConfig, ProxyProviderConfig, RawRule, RuleProviderConfig, strict_policy_error};
use crate::route::allows_no_resolve;

const PROVIDER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PROVIDER_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct BlockingWork {
    permit: Option<Arc<OwnedSemaphorePermit>>,
    check_only: bool,
}

impl BlockingWork {
    pub(crate) fn for_reload(permit: OwnedSemaphorePermit) -> Self {
        Self { permit: Some(Arc::new(permit)), check_only: false }
    }

    pub(crate) async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let permit = self.permit.clone();
        tokio::task::spawn_blocking(move || {
            // Timing out the request cannot cancel synchronous work already running.
            let _permit = permit;
            work()
        })
        .await
        .map_err(io::Error::other)?
    }
}

fn require_regular(metadata: fs::Metadata) -> io::Result<fs::Metadata> {
    if metadata.is_file() {
        Ok(metadata)
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a regular file"))
    }
}

fn open_regular(path: &Path, options: &mut OpenOptions) -> io::Result<(File, fs::Metadata)> {
    // Verify the opened handle too. On Unix a concurrent replacement with a
    // FIFO must not make open block after the preliminary metadata check.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    let metadata = require_regular(file.metadata()?)?;
    Ok((file, metadata))
}

pub(crate) fn read_bounded_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    require_regular(fs::metadata(path)?)?;
    let (file, metadata) = open_regular(path, OpenOptions::new().read(true))?;
    let too_large = || io::Error::new(io::ErrorKind::InvalidData, format!("file exceeds {limit} bytes"));
    if metadata.len() > limit as u64 {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(too_large());
    }
    Ok(bytes)
}

pub(crate) fn read_bounded_text(path: &Path, limit: usize) -> io::Result<String> {
    String::from_utf8(read_bounded_file(path, limit)?)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn write_provider_cache(path:&Path, bytes:&[u8])->io::Result<()> {
    if let Some(parent)=path.parent(){fs::create_dir_all(parent)?;}
    if let Ok(metadata)=fs::symlink_metadata(path){require_regular(metadata)?;}
    let tmp=path.with_extension(format!("cache-{:016x}.tmp",rand::random::<u64>()));
    let mut options=OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)] {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file=options.open(&tmp)?;
    let result=(||{
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp,path)
    })();
    if result.is_err(){let _=fs::remove_file(tmp);}
    result
}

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
    strict: bool,
    check_only: bool,
) -> io::Result<LoadedProviders> {
    load_all_with_work(proxy_providers, rule_providers, base_dir, strict, &BlockingWork { check_only, permit: None }).await
}

pub(crate) async fn load_all_with_work(
    proxy_providers: &BTreeMap<String, ProxyProviderConfig>,
    rule_providers: &BTreeMap<String, RuleProviderConfig>,
    base_dir: Option<&Path>,
    strict: bool,
    work: &BlockingWork,
) -> io::Result<LoadedProviders> {
    if proxy_providers.is_empty() && rule_providers.is_empty() {
        return Ok(LoadedProviders {
            proxy_sets: HashMap::new(),
            rule_sets: HashMap::new(),
            warnings: Vec::new(),
        });
    }
    let client = work
        .run(|| {
            reqwest::Client::builder()
                .timeout(PROVIDER_TIMEOUT)
                .user_agent(concat!("AvenRoute/", env!("CARGO_PKG_VERSION"), " (Mihomo/sing-box compatible)"))
                .build()
                .map_err(io::Error::other)
        })
        .await?;

    let mut proxy_sets = HashMap::new();
    let mut rule_sets = HashMap::new();
    let mut warnings = Vec::new();

    for (name, cfg) in proxy_providers {
        let filter=cfg.filter.clone();
        let result=fetch_provider_content(&client,&cfg.provider_type,cfg.url.as_deref(),cfg.path.as_deref(),base_dir,work,move |bytes|{
            parse_proxy_provider(text(bytes)?,filter.as_deref(),strict)
        }).await;
        match result {
            Ok((proxies, skipped))=>{
                warnings.extend(skipped.into_iter().map(|label|format!("proxy-provider `{name}`: skipped malformed {label}")));
                proxy_sets.insert(name.clone(),proxies);
            }
            Err(err)=>warnings.push(format!("proxy-provider `{name}` load or parse error: {err}")),
        }
        if strict && let Some(warning)=warnings.first(){return Err(strict_policy_error(warning))}
    }
    for (name,cfg) in rule_providers {
        let behavior=cfg.behavior.as_deref().unwrap_or("classical").to_ascii_lowercase();
        let format=cfg.format.as_deref().map(str::to_ascii_lowercase);
        let result=fetch_provider_content(&client,&cfg.provider_type,cfg.url.as_deref(),cfg.path.as_deref(),base_dir,work,move |bytes|{
            if format.as_deref()==Some("mrs"){
                return Ok(vec![RawRule::Mrs(Arc::new(crate::mrs::Set::read(bytes,&behavior)?))])
            }
            if !matches!(behavior.as_str(),"classical"|"domain"|"ipcidr") || !matches!(format.as_deref(),None|Some("yaml"|"text")){
                return Err(io::Error::new(io::ErrorKind::InvalidInput,"unsupported behavior or format"))
            }
            if strict {parse_strict_rule_provider(text(bytes)?,&behavior,format.as_deref())}
            else {Ok(parse_rule_provider(text(bytes)?,&behavior))}
        }).await;
        match result {
            Ok(rules)=>{rule_sets.insert(name.clone(),rules);}
            Err(err)=>warnings.push(format!("rule-provider `{name}` load or parse error: {err}")),
        }
        if strict && let Some(warning)=warnings.first(){return Err(strict_policy_error(warning))}
    }

    Ok(LoadedProviders {
        proxy_sets,
        rule_sets,
        warnings,
    })
}

fn text(bytes:&[u8])->io::Result<&str>{
    std::str::from_utf8(bytes).map_err(|e|io::Error::new(io::ErrorKind::InvalidData,e))
}

async fn fetch_provider_content<T:Send+'static>(
    client:&reqwest::Client, kind:&str,url:Option<&str>,path:Option<&str>,base:Option<&Path>,
    work:&BlockingWork,parse:impl Fn(&[u8])->io::Result<T>+Send+'static
)->io::Result<T>{
    let cache=path.map(|p|resolve_path(p,base));
    let remote=if kind.eq_ignore_ascii_case("http"){
        let url=url.ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"HTTP provider missing URL"))?;
        match client.get(url).send().await{
            Ok(resp) if resp.status().is_success()=>Some(read_provider_response(resp).await),
            _=>Some(Err(io::Error::other("HTTP provider download failed"))),
        }
    }else if kind.eq_ignore_ascii_case("file"){None}
    else{return Err(io::Error::new(io::ErrorKind::InvalidInput,"unsupported provider type"))};
    let check_only = work.check_only;
    work.run(move||{
        if let Some(download)=remote{
            match download.and_then(|bytes|Ok((parse(&bytes)?,bytes))){
                Ok((value,bytes))=>{
                    if !check_only && let Some(path)=cache && let Err(e)=write_provider_cache(&path,&bytes){eprintln!("[warn] provider cache: {e}")}
                    return Ok(value)
                }
                Err(e)=>{
                    if !cache.as_ref().is_some_and(|p|p.is_file()){return Err(e)}
                    eprintln!("[warn] {e}; trying last cached provider");
                }
            }
        }
        let path=cache.ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"file provider missing path"))?;
        parse(&read_bounded_file(&path,MAX_PROVIDER_BYTES)?)
    }).await
}

async fn read_provider_response(mut response: reqwest::Response) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        if chunk.len() > MAX_PROVIDER_BYTES - bytes.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP provider exceeds 16 MiB"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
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

fn parse_proxy_provider(content: &str, filter: Option<&str>, strict: bool) -> io::Result<(Vec<ProxyConfig>, Vec<String>)> {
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
    let mut skipped = Vec::new();
    for (index, item) in raw_items.into_iter().enumerate() {
        let label = crate::config::item_label("proxy", index, &item);
        match serde_yaml::from_value::<ProxyConfig>(item) {
            Ok(p) => proxies.push(p),
            Err(_) if strict => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("malformed {label}"))),
            Err(_) => skipped.push(label),
        }
    }
    if proxies.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected YAML with `proxies:` or list of proxy objects; skipped {}", skipped.join(", ")),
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

    Ok((proxies, skipped))
}

fn parse_strict_rule_provider(content: &str, behavior: &str, format: Option<&str>) -> io::Result<Vec<RawRule>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Payload {
        payload: Vec<String>,
    }

    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let entries: Vec<String> = match format {
        Some("yaml") | None => serde_yaml::from_str::<Payload>(content)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, format!("invalid YAML payload: {err}")))?
            .payload,
        Some("text") => content.lines().map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned).collect(),
        Some(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported format")),
    };
    if entries.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty payload"));
    }
    for (index, entry) in entries.iter().enumerate() {
        let valid = if behavior.eq_ignore_ascii_case("classical") {
            let parts: Vec<_> = entry.split(',').map(str::trim).collect();
            let kind = parts[0].to_ascii_uppercase();
            parts.len() >= 2 && !kind.is_empty() && !parts[1].is_empty()
                && !matches!(kind.as_str(), "RULE-SET" | "MATCH" | "FINAL")
                && (parts.len() == 2 || (parts.len() == 3
                    && allows_no_resolve(&kind)
                    && parts[2].eq_ignore_ascii_case("no-resolve")))
        } else {
            !entry.trim().is_empty()
        };
        if !valid {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("malformed entry #{}", index + 1)));
        }
    }
    Ok(compile_entries(entries, behavior))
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

    compile_entries(entries, behavior)
}

fn compile_entries(entries: Vec<String>, behavior: &str) -> Vec<RawRule> {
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
