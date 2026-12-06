use std::io;
use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use serde::Deserialize;
use tokio::net::{TcpStream, lookup_host};

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Direct,
    Reject,
}

#[derive(Deserialize)]
#[serde(tag = "match", rename_all = "snake_case", deny_unknown_fields)]
pub enum Rule {
    Domain { value: String, action: Action },
    DomainSuffix { value: String, action: Action },
    IpCidr { value: IpNet, action: Action },
}

#[derive(Debug)]
enum Host {
    Ip(IpAddr),
    Domain { name: String, absolute: bool },
}

#[derive(Debug)]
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
                name: domain(host).ok_or_else(invalid_target)?,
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
}

fn invalid_target() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid proxy target")
}

fn domain(value: &str) -> Option<String> {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.len() > 253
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

pub struct Router {
    rules: Vec<Rule>,
    default_action: Action,
}

impl Router {
    pub fn new(mut rules: Vec<Rule>, default_action: Action) -> io::Result<Self> {
        for rule in &mut rules {
            if let Rule::Domain { value, .. } | Rule::DomainSuffix { value, .. } = rule {
                *value = domain(value).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid rule domain: {value}"),
                    )
                })?;
            }
        }
        Ok(Self {
            rules,
            default_action,
        })
    }

    // An unresolved address can affect a CIDR rule before any later match.
    fn decision(&self, host: Option<&str>, ip: Option<IpAddr>) -> Option<Action> {
        for rule in &self.rules {
            match rule {
                Rule::Domain { value, action } if host == Some(value.as_str()) => {
                    return Some(*action);
                }
                Rule::DomainSuffix { value, action }
                    if host.is_some_and(|host| {
                        host == value
                            || host
                                .strip_suffix(value.as_str())
                                .is_some_and(|prefix| prefix.ends_with('.'))
                    }) =>
                {
                    return Some(*action);
                }
                Rule::IpCidr { value, action } if value.contains(&ip?) => return Some(*action),
                _ => {}
            }
        }
        Some(self.default_action)
    }

    pub async fn connect(&self, target: &Target) -> io::Result<TcpStream> {
        let (host, addresses) = match &target.host {
            Host::Ip(ip) => (None, vec![SocketAddr::new(*ip, target.port)]),
            Host::Domain { name, absolute } => {
                if self.decision(Some(name), None) == Some(Action::Reject) {
                    return Err(rejected());
                }
                let dns_name = if *absolute {
                    format!("{name}.")
                } else {
                    name.clone()
                };
                let addresses = lookup_host((dns_name.as_str(), target.port))
                    .await?
                    .collect();
                (Some(name.as_str()), addresses)
            }
        };
        let mut failure = None;
        let mut blocked = false;
        for address in addresses {
            if self.decision(host, Some(address.ip().to_canonical())) == Some(Action::Reject) {
                blocked = true;
                continue;
            }
            match TcpStream::connect(address).await {
                Ok(stream) => return Ok(stream),
                Err(error) => failure = Some(error),
            }
        }
        Err(failure.unwrap_or_else(|| {
            if blocked {
                rejected()
            } else {
                io::Error::new(io::ErrorKind::NotFound, "no destination addresses")
            }
        }))
    }
}

fn rejected() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "rejected by routing rules")
}
