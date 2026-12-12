use std::{io, net::IpAddr};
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

    #[cfg(feature="full")]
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

pub fn encode_socks_addr(buf: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match target.ip() {
        Some(IpAddr::V4(v4)) => {
            buf.push(1);
            buf.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            buf.push(4);
            buf.extend_from_slice(&v6.octets());
        }
        None => {
            let domain = target.host_str();
            let bytes = domain.as_bytes();
            if bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "domain name exceeds 255 bytes",
                ));
            }
            buf.push(3);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        }
    }
    buf.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}
