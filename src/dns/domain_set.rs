use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

use prost::Message;
use regex::Regex;

use crate::config::RawRule;
use crate::route::normalize_domain;

const MAX_DATABASE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default, Clone)]
pub(crate) struct DomainSet {
    mrs: Option<std::sync::Arc<crate::mrs::Set>>,
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    regex: Vec<Regex>,
}

impl DomainSet {
    pub(crate) fn from_provider(rules: &[RawRule]) -> Self {
        let mut set = Self::default();
        for rule in rules {
            if let RawRule::Mrs(s)=rule && matches!(s.as_ref(),crate::mrs::Set::Domains{..}) {
                set.mrs=Some(s.clone());
                continue;
            }
            let RawRule::Structured { kind, value, .. } = rule else {
                continue;
            };
            match kind.to_ascii_uppercase().as_str() {
                "DOMAIN" => set.insert(3, value),
                "DOMAIN-SUFFIX" => set.insert(2, value),
                "DOMAIN-KEYWORD" => set.insert(0, value),
                "DOMAIN-REGEX" => set.insert(1, value),
                _ => {}
            }
        }
        set
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.mrs.is_none() && self.exact.is_empty()
            && self.suffix.is_empty()
            && self.keywords.is_empty()
            && self.regex.is_empty()
    }

    pub(crate) fn matches(&self, host: &str) -> bool {
        self.mrs.as_ref().is_some_and(|x|x.domain(host)) || self.exact.contains(host)
            || std::iter::once(host)
                .chain(
                    host.match_indices('.')
                        .map(|(offset, _)| &host[offset + 1..]),
                )
                .any(|suffix| self.suffix.contains(suffix))
            || self.keywords.iter().any(|value| host.contains(value))
            || self.regex.iter().any(|pattern| pattern.is_match(host))
    }

    fn insert(&mut self, kind: i32, value: &str) {
        match kind {
            0 if !value.is_empty() => self.keywords.push(value.to_ascii_lowercase()),
            1 if !value.is_empty() && value.len() <= 4096 => {
                if let Ok(pattern) = regex::RegexBuilder::new(value)
                    .size_limit(1024 * 1024)
                    .build()
                {
                    self.regex.push(pattern);
                }
            }
            2 | 3 => {
                if let Some(domain) = normalize_domain(value) {
                    if kind == 2 {
                        self.suffix.insert(domain);
                    } else {
                        self.exact.insert(domain);
                    }
                }
            }
            _ => {}
        }
    }
}

// The fields used from the GeoSiteList protobuf wire format. Prost skips the
// optional resource metadata from producers that include it.
#[derive(Message)]
struct Database {
    #[prost(message, repeated, tag = "1")]
    groups: Vec<Category>,
}

#[derive(Message)]
struct Category {
    #[prost(string, tag = "1")]
    country_code: String,
    #[prost(message, repeated, tag = "2")]
    domains: Vec<Domain>,
    #[prost(string, tag = "4")]
    code: String,
}

#[derive(Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<Attribute>,
}

#[derive(Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
}

pub(crate) struct GeoSite(HashMap<String, Vec<Domain>>);

impl GeoSite {
    pub(crate) fn load(path: &Path) -> io::Result<Self> {
        let data = crate::provider::read_bounded_file(path, MAX_DATABASE_BYTES)?;
        let database = Database::decode(data.as_slice()).map_err(io::Error::other)?;
        let groups = database
            .groups
            .into_iter()
            .map(|category| {
                let code = if category.code.is_empty() {
                    category.country_code
                } else {
                    category.code
                };
                (code.to_ascii_lowercase(), category.domains)
            })
            .collect();
        Ok(Self(groups))
    }

    pub(crate) fn select(&self, selector: &str) -> Option<DomainSet> {
        let mut parts = selector.split('@');
        let domains = self.0.get(&parts.next()?.to_ascii_lowercase())?;
        let attributes: Vec<_> = parts.collect();
        if attributes.iter().any(|a| a.is_empty() || *a == "!") {
            return None;
        }
        let mut set = DomainSet::default();
        for domain in domains {
            if attributes.iter().all(|attribute| {
                let key = attribute.strip_prefix('!').unwrap_or(attribute);
                let present = domain
                    .attributes
                    .iter()
                    .any(|a| a.key.eq_ignore_ascii_case(key));
                present != attribute.starts_with('!')
            }) {
                set.insert(domain.kind, &domain.value);
            }
        }
        Some(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_geosite_protobuf_and_filters_attributes() {
        let database = Database {
            groups: vec![Category {
                country_code: "FIXTURE".to_owned(),
                code: String::new(),
                domains: vec![
                    Domain {
                        kind: 2,
                        value: "sub.example.test".to_owned(),
                        attributes: vec![Attribute {
                            key: "test-tag".to_owned(),
                        }],
                    },
                    Domain {
                        kind: 3,
                        value: "apex.example.test".to_owned(),
                        attributes: Vec::new(),
                    },
                ],
            }],
        };
        let path =
            std::env::temp_dir().join(format!("avenroute-geosite-{}.dat", rand::random::<u64>()));
        std::fs::write(&path, database.encode_to_vec()).unwrap();
        let geosite = GeoSite::load(&path);
        std::fs::remove_file(path).unwrap();
        let geosite = geosite.unwrap();
        let tagged = geosite.select("fixture@test-tag").unwrap();
        assert!(tagged.matches("www.sub.example.test"));
        assert!(!tagged.matches("apex.example.test"));
        let untagged = geosite.select("fixture@!test-tag").unwrap();
        assert!(untagged.matches("apex.example.test"));
        assert!(!untagged.matches("www.apex.example.test"));
        assert!(geosite.select("unknown").is_none());
    }
}
