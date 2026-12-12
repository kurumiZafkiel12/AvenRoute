use outbound::{
    shadowsocks::{SsCipher, connect_shadowsocks_over},
    tls::BoxStream,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    net::ToSocketAddrs,
    path::{Path, PathBuf},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    r#type: String,
    format: String,
    behavior: String,
    path: PathBuf,
}
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use target::Target;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
mod route {
    pub use crate::target::Target;
}
mod outbound {
    pub mod shadowsocks;
    pub mod socks5 {
        pub use crate::target::encode_socks_addr;
    }
    pub mod tls {
        use tokio::io::{AsyncRead, AsyncWrite};
        pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
        impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
        pub type BoxStream = Box<dyn Stream>;
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Config {
    #[serde(default)]
    socks_port: Option<u16>,
    #[serde(default)]
    mixed_port: Option<u16>,
    redir_port: Option<u16>,
    #[serde(default)]
    proxies: Vec<Node>,
    rules: Vec<String>,
    max_connections: Option<usize>,
    #[serde(default)]
    rule_providers: BTreeMap<String, Provider>,
    #[serde(default)]
    sniff_tcp: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    name: String,
    r#type: String,
    #[serde(deserialize_with = "resolve_node")]
    server: IpAddr,
    port: u16,
    cipher: String,
    password: String,
}
fn resolve_node<'de, D: serde::Deserializer<'de>>(d: D) -> Result<IpAddr, D::Error> {
    let name = String::deserialize(d)?;
    if let Ok(ip) = name.parse() {
        return Ok(ip);
    }
    let host = target::normalize_domain(&name)
        .ok_or_else(|| serde::de::Error::custom("invalid node host"))?;
    (host.as_str(), 0)
        .to_socket_addrs()
        .map_err(serde::de::Error::custom)?
        .map(|s| s.ip())
        .find(IpAddr::is_ipv4)
        .ok_or_else(|| serde::de::Error::custom("node has no IPv4 address"))
}
enum Match {
    Mrs(Arc<mrs::Set>),
    All,
    Domain(String),
    Suffix(String),
    Net(ipnet::IpNet),
    Port(u16),
}
struct Policy {
    sniff: bool,
    nodes: Vec<Node>,
    rules: Vec<(Match, String)>,
}
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid OpenWrt configuration or request",
    )
}
impl Policy {
    fn compile(cfg: Config, base: &Path) -> io::Result<Self> {
        let mut providers = BTreeMap::new();
        let mut remaining = 8usize << 20;
        let mut storage = 16usize << 20;
        for (key, provider) in cfg.rule_providers {
            if provider.r#type != "file" || provider.format != "mrs" {
                return Err(bad());
            }
            let path = base.join(provider.path);
            if !std::fs::metadata(&path)?.is_file() {
                return Err(bad());
            }
            let file = std::fs::File::open(path)?;
            if !file.metadata()?.is_file() {
                return Err(bad());
            }
            let mut data = Vec::new();
            std::io::Read::read_to_end(
                &mut std::io::Read::take(file, remaining as u64 + 1),
                &mut data,
            )?;
            remaining = remaining.checked_sub(data.len()).ok_or_else(bad)?;
            let set = mrs::Set::read(&data, &provider.behavior)?;
            storage = storage
                .checked_sub(set.storage())
                .ok_or_else(|| io::Error::other("MRS exceeds 16 MiB router memory budget"))?;
            providers.insert(key, Arc::new(set));
        }
        for (i, n) in cfg.proxies.iter().enumerate() {
            if n.r#type != "ss"
                || n.name.is_empty()
                || matches!(n.name.as_str(), "DIRECT" | "REJECT")
                || cfg.proxies[..i].iter().any(|p| p.name == n.name)
                || n.port == 0
                || n.password.is_empty()
                || n.server.is_unspecified()
            {
                return Err(bad());
            }
            let cipher = SsCipher::parse(&n.cipher)?;
            if cipher.is_2022() {
                use base64::Engine;
                if base64::engine::general_purpose::STANDARD
                    .decode(&n.password)
                    .map_err(|_| bad())?
                    .len()
                    != cipher.key_len()
                {
                    return Err(bad());
                }
            }
        }
        let mut rules = vec![];
        for raw in cfg.rules {
            let parts = raw.split(',').map(str::trim).collect::<Vec<_>>();
            let parts = match parts.as_slice() {
                ["RULE-SET" | "IP-CIDR" | "IP-CIDR6", _, _, "no-resolve"] => &parts[..3],
                p => p,
            };
            let (action, parts) = parts.split_last().ok_or_else(bad)?;
            if !matches!(*action, "DIRECT" | "REJECT")
                && !cfg.proxies.iter().any(|n| n.name == *action)
            {
                return Err(bad());
            }
            let cond = match parts {
                ["RULE-SET", key] => Match::Mrs(providers.get(*key).ok_or_else(bad)?.clone()),
                ["MATCH"] => Match::All,
                ["DOMAIN", d] => Match::Domain(target::normalize_domain(d).ok_or_else(bad)?),
                ["DOMAIN-SUFFIX", d] => Match::Suffix(target::normalize_domain(d).ok_or_else(bad)?),
                ["IP-CIDR" | "IP-CIDR6", net] => Match::Net(net.parse().map_err(|_| bad())?),
                ["DST-PORT", p] => Match::Port(p.parse().map_err(|_| bad())?),
                _ => return Err(bad()),
            };
            rules.push((cond, action.to_string()));
        }
        if !matches!(rules.last(), Some((Match::All, _))) {
            return Err(bad());
        }
        Ok(Self {
            sniff: cfg.sniff_tcp,
            nodes: cfg.proxies,
            rules,
        })
    }
    fn select(&self, t: &Target, hint: Option<&str>) -> &str {
        let domain = t.domain_name().or(hint);
        for (m, a) in &self.rules {
            if match m {
                Match::All => true,
                Match::Mrs(set) => {
                    domain.is_some_and(|d| set.domain(d)) || t.ip().is_some_and(|ip| set.ip(ip))
                }
                Match::Domain(d) => domain == Some(d),
                Match::Suffix(d) => domain
                    .is_some_and(|h| h == d || h.strip_suffix(d).is_some_and(|p| p.ends_with('.'))),
                Match::Net(n) => t.ip().is_some_and(|ip| n.contains(&ip)),
                Match::Port(p) => t.port() == *p,
            } {
                return a;
            }
        }
        "REJECT"
    }
    async fn open(&self, t: &Target, hint: Option<&str>) -> io::Result<BoxStream> {
        let a = self.select(t, hint);
        if a == "DIRECT" {
            return Ok(Box::new(
                TcpStream::connect((t.dns_name(), t.port())).await?,
            ));
        }
        let n = self
            .nodes
            .iter()
            .find(|n| n.name == a)
            .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
        let tcp = TcpStream::connect((n.server, n.port)).await?;
        connect_shadowsocks_over(Box::new(tcp), &n.cipher, &n.password, t).await
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Input {
    Socks,
    Mixed,
    Redir,
}
async fn handshake(s: &mut TcpStream, input: Input) -> io::Result<(Target, bool)> {
    let first = s.read_u8().await?;
    if first == 5 {
        let mut methods = vec![0; s.read_u8().await? as usize];
        s.read_exact(&mut methods).await?;
        if !methods.contains(&0) {
            s.write_all(&[5, 255]).await?;
            return Err(bad());
        }
        s.write_all(&[5, 0]).await?;
        let mut req = [0; 4];
        s.read_exact(&mut req).await?;
        if req[..3] != [5, 1, 0] {
            return Err(bad());
        }
        let host = match req[3] {
            1 => std::net::Ipv4Addr::from(s.read_u32().await?).to_string(),
            4 => std::net::Ipv6Addr::from(s.read_u128().await?).to_string(),
            3 => {
                let mut b = vec![0; s.read_u8().await? as usize];
                s.read_exact(&mut b).await?;
                String::from_utf8(b).map_err(|_| bad())?
            }
            _ => return Err(bad()),
        };
        Ok((Target::new(&host, s.read_u16().await?)?, true))
    } else if input == Input::Mixed && first == b'C' {
        let mut b = vec![first];
        while !b.ends_with(b"\r\n\r\n") {
            if b.len() >= 8192 {
                return Err(bad());
            }
            b.push(s.read_u8().await?)
        }
        let line = std::str::from_utf8(&b)
            .map_err(|_| bad())?
            .lines()
            .next()
            .ok_or_else(bad)?;
        let ["CONNECT", addr, "HTTP/1.1" | "HTTP/1.0"] =
            line.split_whitespace().collect::<Vec<_>>()[..]
        else {
            return Err(bad());
        };
        Ok((Target::from_authority(addr)?, false))
    } else {
        Err(bad())
    }
}
// A hint is only for routing. Keep the original socket destination and replay all bytes.
fn name_hint(mut bytes: &[u8]) -> Option<String> {
    fn block<'a>(s: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
        let len = s
            .split_off(..width)?
            .iter()
            .fold(0usize, |n, b| n * 256 + usize::from(*b));
        s.split_off(..len)
    }
    if bytes.first() != Some(&22) {
        let end = bytes.windows(4).position(|p| p == b"\r\n\r\n")?;
        let mut fields = std::str::from_utf8(bytes.get(..end)?).ok()?.split("\r\n");
        if !fields.next()?.ends_with(" HTTP/1.1") {
            return None;
        }
        let mut hosts = fields
            .filter_map(|f| f.split_once(':'))
            .filter(|(k, _)| k.eq_ignore_ascii_case("host"));
        let value = hosts.next()?.1.trim();
        if hosts.next().is_some() {
            return None;
        }
        let host = value.split_once(':').map_or(value, |p| p.0);
        return target::normalize_domain(host);
    }
    bytes.split_off(..3)?;
    let mut record = block(&mut bytes, 2)?;
    if record.split_off_first()? != &1 {
        return None;
    }
    let mut hello = block(&mut record, 3)?;
    hello.split_off(..34)?;
    block(&mut hello, 1)?;
    block(&mut hello, 2)?;
    block(&mut hello, 1)?;
    let mut extensions = block(&mut hello, 2)?;
    while !extensions.is_empty() {
        let typ = extensions.split_off(..2)?;
        let mut value = block(&mut extensions, 2)?;
        if typ == [0, 0] {
            let mut names = block(&mut value, 2)?;
            if names.split_off_first()? != &0 {
                return None;
            }
            return target::normalize_domain(std::str::from_utf8(block(&mut names, 2)?).ok()?);
        }
    }
    None
}

async fn sniff(s: &mut TcpStream, data: &mut Vec<u8>) -> io::Result<Option<String>> {
    let mut chunk = [0u8; 1024];
    while data.len() < 8192 {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
        if data.first() == Some(&22) {
            if data.len() < 5
                || data.len() < 5 + usize::from(u16::from_be_bytes([data[3], data[4]]))
            {
                continue;
            }
        } else if !data[0].is_ascii_uppercase() || data.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(name_hint(data));
        } else {
            continue;
        }
        return Ok(name_hint(data));
    }
    Ok(None)
}

#[test]
fn domain_hints() {
    assert_eq!(
        name_hint(b"GET / HTTP/1.1\r\nHost: Example.com:80\r\n\r\n").as_deref(),
        Some("example.com")
    );
    let mut h = vec![22, 3, 1, 0, 67, 1, 0, 0, 63];
    h.extend([0; 34]);
    h.extend(b"\0\0\x02\x13\x01\x01\0\0\x14\0\0\0\x10\0\x0e\0\0\x0bexample.com");
    assert_eq!(name_hint(&h).as_deref(), Some("example.com"));
    for i in 0..h.len() {
        assert!(name_hint(&h[..i]).is_none());
    }
}

async fn relay(mut s: TcpStream, input: Input, p: &Policy) -> io::Result<()> {
    if input == Input::Redir {
        let target = redir::original(&s)?;
        let mut data = Vec::new();
        let hint = if p.sniff {
            timeout(Duration::from_millis(300), sniff(&mut s, &mut data))
                .await
                .unwrap_or(Ok(None))?
        } else {
            None
        };
        let mut peer = timeout(Duration::from_secs(10), p.open(&target, hint.as_deref())).await??;
        peer.write_all(&data).await?;
        tokio::io::copy_bidirectional(&mut s, &mut peer).await?;
        return Ok(());
    }
    let (t, socks) = timeout(Duration::from_secs(10), handshake(&mut s, input)).await??;
    let result = timeout(Duration::from_secs(10), p.open(&t, None))
        .await
        .map_err(io::Error::from)
        .and_then(|r| r);
    let reply: &[u8] = match (socks, result.is_ok()) {
        (true, true) => &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        (true, false) => &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
        (false, true) => b"HTTP/1.1 200 Connection Established\r\n\r\n",
        (false, false) => b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
    };
    s.write_all(reply).await?;
    let mut peer = result?;
    tokio::io::copy_bidirectional(&mut s, &mut peer).await?;
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args == ["--version"] {
        println!("AvenRoute {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let [mode, path] = args.as_slice() else {
        return Err(bad());
    };
    let cfg: Config = serde_yaml::from_slice(&std::fs::read(path)?).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid OpenWrt YAML at {:?}", e.location()),
        )
    })?;
    let inputs = [
        (cfg.socks_port, Input::Socks),
        (cfg.mixed_port, Input::Mixed),
        (cfg.redir_port, Input::Redir),
    ];
    let limit = cfg.max_connections.unwrap_or(128);
    if !(1..=4096).contains(&limit) {
        return Err(bad());
    }
    let policy = Arc::new(Policy::compile(
        cfg,
        Path::new(path).parent().ok_or_else(bad)?,
    )?);
    if inputs.iter().all(|(p, _)| p.is_none()) || inputs.iter().any(|(p, _)| *p == Some(0)) {
        return Err(bad());
    }
    if cfg!(not(target_os = "linux")) && inputs[2].0.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "redir-port requires Linux",
        ));
    }
    let firewall = || -> io::Result<()> {
        println!("{}", inputs[2].0.ok_or_else(bad)?);
        for n in &policy.nodes {
            if n.server.is_ipv4() {
                println!("{}", n.server)
            }
        }
        Ok(())
    };
    if mode == "--firewall" {
        return firewall();
    }
    if mode == "--check" {
        return Ok(());
    }
    if mode != "-f" && mode != "--lan" {
        return Err(bad());
    }
    let cap = Arc::new(tokio::sync::Semaphore::new(limit));
    let mut jobs = tokio::task::JoinSet::new();
    for (port, input) in inputs {
        let Some(port) = port else { continue };
        let addr = SocketAddr::from((
            if input == Input::Redir {
                [0; 4]
            } else {
                [127, 0, 0, 1]
            },
            port,
        ));
        let listener = TcpListener::bind(addr).await?;
        let policy = policy.clone();
        let cap = cap.clone();
        jobs.spawn(async move {
            loop {
                let (s, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => return Err::<(), _>(e),
                };
                let Ok(permit) = cap.clone().try_acquire_owned() else {
                    continue;
                };
                let p = policy.clone();
                tokio::spawn(async move {
                    let _guard = permit;
                    if let Err(e) = relay(s, input, &p).await {
                        eprintln!("relay: {e}")
                    }
                });
            }
        });
    }
    if mode == "--lan" {
        firewall()?;
        println!("READY");
        std::io::Write::flush(&mut std::io::stdout())?;
    }
    jobs.join_next().await.ok_or_else(bad)??
}
#[cfg(test)]
mod policy_tests {
    use super::*;
    #[test]
    fn first_match() {
        let p = Policy::compile(
            serde_yaml::from_str(
                "rules: ['DOMAIN-SUFFIX,test,REJECT','IP-CIDR,192.0.2.0/24,REJECT','MATCH,DIRECT']",
            )
            .unwrap(),
            Path::new("."),
        )
        .unwrap();
        for (h, a) in [
            ("a.test", "REJECT"),
            ("192.0.2.1", "REJECT"),
            ("atest", "DIRECT"),
        ] {
            assert_eq!(p.select(&Target::new(h, 80).unwrap(), None), a)
        }
    }
}
