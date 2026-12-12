use outbound::{
    shadowsocks::{SsCipher, connect_shadowsocks_over},
    tls::BoxStream,
};
use serde::Deserialize;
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
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    name: String,
    r#type: String,
    server: IpAddr,
    port: u16,
    cipher: String,
    password: String,
}
enum Match {
    All,
    Domain(String),
    Suffix(String),
    Net(ipnet::IpNet),
    Port(u16),
}
struct Policy {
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
    fn compile(cfg: Config) -> io::Result<Self> {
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
            let (action, parts) = parts.split_last().ok_or_else(bad)?;
            if !matches!(*action, "DIRECT" | "REJECT")
                && !cfg.proxies.iter().any(|n| n.name == *action)
            {
                return Err(bad());
            }
            let cond = match parts {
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
            nodes: cfg.proxies,
            rules,
        })
    }
    fn select(&self, t: &Target) -> &str {
        for (m, a) in &self.rules {
            if match m {
                Match::All => true,
                Match::Domain(d) => t.domain_name() == Some(d),
                Match::Suffix(d) => t
                    .domain_name()
                    .is_some_and(|h| h == d || h.strip_suffix(d).is_some_and(|p| p.ends_with('.'))),
                Match::Net(n) => t.ip().is_some_and(|ip| n.contains(&ip)),
                Match::Port(p) => t.port() == *p,
            } {
                return a;
            }
        }
        "REJECT"
    }
    async fn open(&self, t: &Target) -> io::Result<BoxStream> {
        let a = self.select(t);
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
async fn relay(mut s: TcpStream, input: Input, p: &Policy) -> io::Result<()> {
    if input == Input::Redir {
        let target = redir::original(&s)?;
        let mut peer = timeout(Duration::from_secs(10), p.open(&target)).await??;
        tokio::io::copy_bidirectional(&mut s, &mut peer).await?;
        return Ok(());
    }
    let (t, socks) = timeout(Duration::from_secs(10), handshake(&mut s, input)).await??;
    let result = timeout(Duration::from_secs(10), p.open(&t))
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
    let policy = Arc::new(Policy::compile(cfg)?);
    if inputs.iter().all(|(p, _)| p.is_none()) || inputs.iter().any(|(p, _)| *p == Some(0)) {
        return Err(bad());
    }
    if cfg!(not(target_os = "linux")) && inputs[2].0.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "redir-port requires Linux",
        ));
    }
    if mode == "--firewall" {
        println!("{}", inputs[2].0.ok_or_else(bad)?);
        for n in &policy.nodes {
            if n.server.is_ipv4() {
                println!("{}", n.server)
            }
        }
        return Ok(());
    }
    if mode == "--check" {
        return Ok(());
    }
    if mode != "-f" {
        return Err(bad());
    }
    let cap = Arc::new(tokio::sync::Semaphore::new(128));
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
        )
        .unwrap();
        for (h, a) in [
            ("a.test", "REJECT"),
            ("192.0.2.1", "REJECT"),
            ("atest", "DIRECT"),
        ] {
            assert_eq!(p.select(&Target::new(h, 80).unwrap()), a)
        }
    }
}
