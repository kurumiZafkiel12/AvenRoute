use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::path::Path;

use prost::Message;
use regex::Regex;

use crate::config::RawRule;
use crate::route::normalize_domain;

const MAX_DATABASE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Default)]
pub(super) struct DomainSet {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    regex: Vec<Regex>,
}

impl DomainSet {
    pub(super) fn from_provider(rules: &[RawRule]) -> Self {
        let mut set = Self::default();
        for rule in rules {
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

    pub(super) fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffix.is_empty()
            && self.keywords.is_empty()
            && self.regex.is_empty()
    }

    pub(super) fn matches(&self, host: &str) -> bool {
        self.exact.contains(host)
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

pub(super) struct GeoSite(HashMap<String, Vec<Domain>>);

impl GeoSite {
    pub(super) fn load(path: &Path) -> io::Result<Self> {
        let mut data = Vec::new();
        std::fs::File::open(path)?
            .take(MAX_DATABASE_BYTES + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > MAX_DATABASE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "geosite database exceeds 32 MiB",
            ));
        }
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

    pub(super) fn select(&self, selector: &str) -> Option<DomainSet> {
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
