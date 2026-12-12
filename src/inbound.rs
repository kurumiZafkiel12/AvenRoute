use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy_bidirectional_with_sizes};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::config::AuthCredential;
use crate::route::{Router, Target};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_HEADER_LIMIT: usize = 16384;

type Client = BufReader<TcpStream>;

#[derive(Clone, Copy)]
pub enum Inbound {
    Socks5,
    Http,
    Mixed,
    Redir,
}

#[derive(Clone)]
struct ActiveConn {
    id: u64,
    host: String,
    port: u16,
    outbound: String,
    network: &'static str,
}

pub struct ConnectionTracker {
    next_id: AtomicU64,
    upload_total: AtomicU64,
    download_total: AtomicU64,
    active: RwLock<HashMap<u64, ActiveConn>>,
    cancel_tx: tokio::sync::watch::Sender<u64>,
}

impl ConnectionTracker {
    pub fn new() -> Self {
        let (cancel_tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            next_id: AtomicU64::new(1),
            upload_total: AtomicU64::new(0),
            download_total: AtomicU64::new(0),
            active: RwLock::new(HashMap::new()),
            cancel_tx,
        }
    }

    fn subscribe_cancel(&self) -> tokio::sync::watch::Receiver<u64> {
        self.cancel_tx.subscribe()
    }

    fn register(&self, target: &Target, outbound: &str, network: &'static str) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.active.write() {
            map.insert(
                id,
                ActiveConn {
                    id,
                    host: target.host_str(),
                    port: target.port(),
                    outbound: outbound.to_owned(),
                    network,
                },
            );
        }
        id
    }

    fn unregister(&self, id: u64, up: u64, down: u64) {
        self.upload_total.fetch_add(up, Ordering::Relaxed);
        self.download_total.fetch_add(down, Ordering::Relaxed);
        if let Ok(mut map) = self.active.write() {
            map.remove(&id);
        }
    }

    pub fn clear_active(&self) {
        if let Ok(mut map) = self.active.write() {
            map.clear();
        }
        let next = self.cancel_tx.borrow().wrapping_add(1);
        let _ = self.cancel_tx.send(next);
    }

    pub fn snapshot(&self) -> Value {
        let conns: Vec<Value> = self
            .active
            .read()
            .map(|map| {
                map.values()
                    .map(|c| {
                        json!({
                            "id": c.id.to_string(),
                            "metadata": {
                                "network": c.network,
                                "host": c.host,
                                "destinationPort": c.port.to_string(),
                            },
                            "chains": [c.outbound],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        json!({
            "downloadTotal": self.download_total.load(Ordering::Relaxed),
            "uploadTotal": self.upload_total.load(Ordering::Relaxed),
            "connections": conns,
        })
    }
}

// Most streams are downstream-heavy. Keep the upload buffer small for
// long-lived idle tunnels. See examples/relay_profile.rs for the call counts.
async fn relay<A, B>(client: &mut A, upstream: &mut B) -> io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    copy_bidirectional_with_sizes(client, upstream, 8 * 1024, 32 * 1024).await
}

pub async fn handle(
    stream: TcpStream,
    inbound: Inbound,
    router: &Arc<Router>,
    auth: &[AuthCredential],
    tracker: &Arc<ConnectionTracker>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let peer_ip = stream.peer_addr().map(|a| a.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut client = BufReader::new(stream);

    let effective = match inbound {
        Inbound::Redir => {
            let target = crate::redir::original(client.get_ref())?;
            let (mut upstream, name) = timeout(CONNECT_TIMEOUT, router.connect(&target)).await??;
            let id = tracker.register(&target, &name, "tcp");
            let mut cancel = tracker.subscribe_cancel();
            let result = tokio::select! {
                r = relay(&mut client, &mut upstream) => r,
                _ = cancel.changed() => Ok((0, 0)),
            };
            let (up,down) = result.as_ref().copied().unwrap_or_default();
            tracker.unregister(id,up,down);
            return result.map(|_|());
        }
        Inbound::Socks5 => Inbound::Socks5,
        Inbound::Http => Inbound::Http,
        Inbound::Mixed => {
            let buf = timeout(HANDSHAKE_TIMEOUT, client.fill_buf()).await??;
            if buf.is_empty() {
                return Ok(());
            }
            if buf[0] == 5 {
                Inbound::Socks5
            } else {
                Inbound::Http
            }
        }
    };

    match effective {
        Inbound::Socks5 => handle_socks5(&mut client, peer_ip, router, auth, tracker).await,
        Inbound::Http => handle_http(&mut client, router, auth, tracker).await,
        Inbound::Redir | Inbound::Mixed => unreachable!(),
    }
}

struct Failure {
    reply: Option<u16>,
    error: io::Error,
}

impl Failure {
    fn protocol(code: u16, message: &'static str) -> Self {
        Self {
            reply: Some(code),
            error: io::Error::new(io::ErrorKind::InvalidData, message),
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self { reply: None, error }
    }
}

enum SocksRequest {
    Connect(Target),
    UdpAssociate,
}

async fn handle_socks5(
    client: &mut Client,
    peer_ip: IpAddr,
    router: &Arc<Router>,
    auth: &[AuthCredential],
    tracker: &Arc<ConnectionTracker>,
) -> io::Result<()> {
    let req = match timeout(HANDSHAKE_TIMEOUT, read_socks5(client, auth)).await? {
        Ok(req) => req,
        Err(failure) => {
            if let Some(code) = failure.reply {
                let _ = reply_socks5(client, code as u8, None).await;
            }
            return Err(failure.error);
        }
    };

    match req {
        SocksRequest::Connect(target) => {
            let connection = timeout(CONNECT_TIMEOUT, router.connect(&target)).await;
            let (mut upstream, outbound_name) =
                match connection.unwrap_or_else(|elapsed| Err(elapsed.into())) {
                    Ok(res) => res,
                    Err(error) => {
                        eprintln!("[route] SOCKS5 {} failed: {error}", target.authority());
                        let code = match error.kind() {
                            io::ErrorKind::PermissionDenied => 2,
                            io::ErrorKind::NetworkUnreachable => 3,
                            io::ErrorKind::ConnectionRefused => 5,
                            _ => 4,
                        };
                        let _ = reply_socks5(client, code, None).await;
                        return Err(error);
                    }
                };
            let local_bind = client.get_ref().local_addr().ok();
            reply_socks5(client, 0, local_bind).await?;

            let conn_id = tracker.register(&target, &outbound_name, "tcp");
            let mut cancel_rx = tracker.subscribe_cancel();
            let copy_res = tokio::select! {
                res = relay(client, &mut upstream) => res,
                _ = cancel_rx.changed() => Ok((0, 0)),
            };
            let (up, down) = copy_res.as_ref().copied().unwrap_or((0, 0));
            tracker.unregister(conn_id, up, down);
            copy_res.map(|_| ())
        }
        SocksRequest::UdpAssociate => {
            handle_socks5_udp(client, peer_ip, router).await
        }
    }
}

async fn read_socks5(client: &mut Client, auth: &[AuthCredential]) -> Result<SocksRequest, Failure> {
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected SOCKS5 greeting").into());
    }
    let mut methods = [0u8; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    client.read_exact(methods).await?;

    if auth.is_empty() {
        if !methods.contains(&0) {
            client.write_all(&[5, 255]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no supported SOCKS5 auth method",
            )
            .into());
        }
        client.write_all(&[5, 0]).await?;
    } else {
        if !methods.contains(&2) {
            client.write_all(&[5, 255]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 username/password auth required",
            )
            .into());
        }
        client.write_all(&[5, 2]).await?;

        let ver = client.read_u8().await?;
        if ver != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 auth version").into());
        }
        let ulen = usize::from(client.read_u8().await?);
        let mut ubuf = vec![0u8; ulen];
        client.read_exact(&mut ubuf).await?;
        let plen = usize::from(client.read_u8().await?);
        let mut pbuf = vec![0u8; plen];
        client.read_exact(&mut pbuf).await?;

        let user = String::from_utf8_lossy(&ubuf);
        let pass = String::from_utf8_lossy(&pbuf);
        let valid = auth
            .iter()
            .any(|cred| cred.username == user && cred.password == pass);
        if !valid {
            client.write_all(&[1, 1]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid SOCKS5 credentials",
            )
            .into());
        }
        client.write_all(&[1, 0]).await?;
    }

    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 {
        return Err(Failure::protocol(1, "invalid SOCKS5 request"));
    }

    let cmd = request[1];
    let host = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let len = usize::from(client.read_u8().await?);
            let mut bytes = [0u8; 255];
            client.read_exact(&mut bytes[..len]).await?;
            std::str::from_utf8(&bytes[..len])
                .map_err(|_| Failure::protocol(8, "invalid SOCKS5 domain encoding"))?
                .to_owned()
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => return Err(Failure::protocol(8, "unsupported SOCKS5 address type")),
    };
    let port = client.read_u16().await?;

    match cmd {
        1 => {
            let target = Target::new(&host, port)
                .map_err(|_| Failure::protocol(8, "invalid SOCKS5 destination"))?;
            Ok(SocksRequest::Connect(target))
        }
        3 => Ok(SocksRequest::UdpAssociate),
        _ => Err(Failure::protocol(
            7,
            "only SOCKS5 CONNECT and UDP ASSOCIATE are supported",
        )),
    }
}

async fn handle_socks5_udp(
    client: &mut Client,
    peer_ip: IpAddr,
    router: &Arc<Router>,
) -> io::Result<()> {
    let bind_ip = client
        .get_ref()
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client_udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    let relay_addr = client_udp.local_addr()?;
    reply_socks5(client, 0, Some(relay_addr)).await?;

    let remote_bind = if relay_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let upstream_udp = UdpSocket::bind(remote_bind).await?;
    crate::egress::bind(&upstream_udp,remote_bind.parse().map_err(io::Error::other)?)?;

    let mut tcp_buf = [0u8; 16];
    let mut c_buf = vec![0u8; 65535];
    let mut u_buf = vec![0u8; 65535];
    let mut client_src: Option<SocketAddr> = None;

    loop {
        tokio::select! {
            // Keep-alive TCP control channel; closing it tears down UDP association
            res = client.read(&mut tcp_buf) => {
                match res {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(_) => {}
                }
            }
            res = client_udp.recv_from(&mut c_buf) => {
                let (n, src) = res?;
                if src.ip() != peer_ip && !peer_ip.is_loopback() {
                    continue;
                }
                client_src = Some(src);
                if let Some((target, payload)) = parse_socks5_udp_packet(&c_buf[..n]) {
                    let (outbound, effective_target, _) = router.decide_udp(&target).await;
                    if router.outbounds().is_reject(&outbound) {
                        continue;
                    }
                    // Try UDP-over-Proxy first; None means DIRECT
                    match router
                        .outbounds()
                        .exchange_udp(&outbound, &effective_target, payload)
                        .await
                    {
                        Ok(Some(reply_payload)) => {
                            let fake_from = effective_target
                                .ip()
                                .map(|ip| SocketAddr::new(ip, effective_target.port()))
                                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), effective_target.port()));
                            let wrapped = build_socks5_udp_packet(fake_from, &reply_payload);
                            let _ = client_udp.send_to(&wrapped, src).await;
                        }
                        Ok(None) => {
                            if let Ok(dest) = router.outbounds().resolve_direct_udp(&effective_target).await {
                                let _ = upstream_udp.send_to(payload, dest).await;
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
            res = upstream_udp.recv_from(&mut u_buf) => {
                let (n, from) = res?;
                if let Some(c_src) = client_src {
                    let wrapped = build_socks5_udp_packet(from, &u_buf[..n]);
                    let _ = client_udp.send_to(&wrapped, c_src).await;
                }
            }
        }
    }
}

fn parse_socks5_udp_packet(packet: &[u8]) -> Option<(Target, &[u8])> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    let (host, offset) = match packet[3] {
        1 => {
            if packet.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            (ip.to_string(), 8)
        }
        3 => {
            if packet.len() < 5 {
                return None;
            }
            let len = usize::from(packet[4]);
            if packet.len() < 5 + len + 2 {
                return None;
            }
            let domain = std::str::from_utf8(&packet[5..5 + len]).ok()?;
            (domain.to_owned(), 5 + len)
        }
        4 => {
            if packet.len() < 22 {
                return None;
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[4..20]);
            (Ipv6Addr::from(bytes).to_string(), 20)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let target = Target::new(&host, port).ok()?;
    Some((target, &packet[offset + 2..]))
}

fn build_socks5_udp_packet(from: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    match from {
        SocketAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

async fn reply_socks5(
    client: &mut Client,
    code: u8,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    let mut response = Vec::with_capacity(22);
    response.extend_from_slice(&[5, code, 0]);
    match bound {
        Some(SocketAddr::V4(address)) => {
            response.push(1);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
        Some(SocketAddr::V6(address)) => {
            response.push(4);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
        None => response.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]),
    }
    client.write_all(&response).await
}

enum HttpRequest {
    Connect(Target),
    Plain { target: Target, rewritten_head: Vec<u8> },
}

async fn handle_http(
    client: &mut Client,
    router: &Arc<Router>,
    auth: &[AuthCredential],
    tracker: &Arc<ConnectionTracker>,
) -> io::Result<()> {
    let req = match timeout(HANDSHAKE_TIMEOUT, read_http(client, auth)).await? {
        Ok(req) => req,
        Err(failure) => {
            if let Some(code) = failure.reply {
                let _ = reply_http(client, code).await;
            }
            return Err(failure.error);
        }
    };

    match req {
        HttpRequest::Connect(target) => {
            let connection = timeout(CONNECT_TIMEOUT, router.connect(&target)).await;
            let (mut upstream, outbound_name) =
                match connection.unwrap_or_else(|elapsed| Err(elapsed.into())) {
                    Ok(res) => res,
                    Err(error) => {
                        let code = match error.kind() {
                            io::ErrorKind::PermissionDenied => 403,
                            io::ErrorKind::TimedOut => 504,
                            _ => 502,
                        };
                        let _ = reply_http(client, code).await;
                        eprintln!("[route] HTTP {} failed: {error}", target.authority());
                        return Err(error);
                    }
                };
            reply_http(client, 200).await?;

            let conn_id = tracker.register(&target, &outbound_name, "tcp");
            let mut cancel_rx = tracker.subscribe_cancel();
            let copy_res = tokio::select! {
                res = relay(client, &mut upstream) => res,
                _ = cancel_rx.changed() => Ok((0, 0)),
            };
            let (up, down) = copy_res.as_ref().copied().unwrap_or((0, 0));
            tracker.unregister(conn_id, up, down);
            copy_res.map(|_| ())
        }
        HttpRequest::Plain {
            target,
            rewritten_head,
        } => {
            let connection = timeout(CONNECT_TIMEOUT, router.connect(&target)).await;
            let (mut upstream, outbound_name) =
                match connection.unwrap_or_else(|elapsed| Err(elapsed.into())) {
                    Ok(res) => res,
                    Err(error) => {
                        let code = match error.kind() {
                            io::ErrorKind::PermissionDenied => 403,
                            io::ErrorKind::TimedOut => 504,
                            _ => 502,
                        };
                        let _ = reply_http(client, code).await;
                        eprintln!("[route] HTTP {} failed: {error}", target.authority());
                        return Err(error);
                    }
                };
            upstream.write_all(&rewritten_head).await?;

            let conn_id = tracker.register(&target, &outbound_name, "tcp");
            let mut cancel_rx = tracker.subscribe_cancel();
            let copy_res = tokio::select! {
                res = relay(client, &mut upstream) => res,
                _ = cancel_rx.changed() => Ok((0, 0)),
            };
            let (up, down) = copy_res.as_ref().copied().unwrap_or((0, 0));
            tracker.unregister(conn_id, up, down);
            copy_res.map(|_| ())
        }
    }
}

async fn read_http(client: &mut Client, auth: &[AuthCredential]) -> Result<HttpRequest, Failure> {
    let mut request = Vec::new();
    loop {
        let remaining = (HTTP_HEADER_LIMIT - request.len()) as u64;
        if remaining == 0 {
            return Err(Failure::protocol(431, "HTTP headers too large"));
        }
        if (&mut *client)
            .take(remaining)
            .read_until(b'\n', &mut request)
            .await?
            == 0
        {
            return Err(Failure::protocol(400, "incomplete HTTP request"));
        }
        if request.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(&request) {
        Ok(httparse::Status::Complete(_)) => {}
        Err(httparse::Error::TooManyHeaders) => {
            return Err(Failure::protocol(431, "too many HTTP headers"));
        }
        _ => return Err(Failure::protocol(400, "malformed HTTP request")),
    }

    if !auth.is_empty() {
        let authorized = parsed
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("Proxy-Authorization"))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")))
            .and_then(|b64| STANDARD.decode(b64.trim()).ok())
            .and_then(|raw| String::from_utf8(raw).ok())
            .and_then(|cred| {
                let (u, p) = cred.split_once(':')?;
                Some(auth.iter().any(|a| a.username == u && a.password == p))
            })
            .unwrap_or(false);
        if !authorized {
            return Err(Failure::protocol(407, "proxy authentication required"));
        }
    }

    let method = parsed.method.unwrap_or_default();
    let raw_path = parsed.path.unwrap_or_default();

    if method == "CONNECT" {
        if parsed.headers.iter().any(|header| {
            header.name.eq_ignore_ascii_case("Transfer-Encoding")
                || (header.name.eq_ignore_ascii_case("Content-Length") && header.value != b"0")
        }) {
            return Err(Failure::protocol(400, "CONNECT request has a body"));
        }
        let target = Target::from_authority(raw_path)
            .map_err(|_| Failure::protocol(400, "invalid CONNECT authority"))?;
        return Ok(HttpRequest::Connect(target));
    }

    // Plain HTTP proxy request: e.g., GET http://example.com:8080/path HTTP/1.1
    let (host_port, origin_path) = if let Some(rest) = raw_path.strip_prefix("http://") {
        match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        }
    } else if let Some(host_hdr) = parsed
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("Host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
    {
        if raw_path.starts_with('/') {
            // Non-proxy origin request without scheme -> treat as invalid proxy target unless Host has authority
            (host_hdr.trim(), raw_path)
        } else {
            return Err(Failure::protocol(400, "invalid HTTP proxy URI"));
        }
    } else {
        return Err(Failure::protocol(400, "missing target host in HTTP request"));
    };

    let target = if host_port.contains(':') && !(host_port.starts_with('[') && host_port.ends_with(']')) {
        Target::from_authority(host_port)
    } else {
        let clean_host = host_port
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_port);
        Target::new(clean_host, 80)
    }
    .map_err(|_| Failure::protocol(400, "invalid HTTP proxy target"))?;

    let version = if parsed.version == Some(0) { "1.0" } else { "1.1" };
    let mut rewritten = format!("{method} {origin_path} HTTP/{version}\r\n");
    let mut has_host = false;
    for h in parsed.headers.iter() {
        if h.name.eq_ignore_ascii_case("Proxy-Connection")
            || h.name.eq_ignore_ascii_case("Proxy-Authorization")
        {
            continue;
        }
        if h.name.eq_ignore_ascii_case("Host") {
            has_host = true;
        }
        rewritten.push_str(h.name);
        rewritten.push_str(": ");
        rewritten.push_str(&String::from_utf8_lossy(h.value));
        rewritten.push_str("\r\n");
    }
    if !has_host {
        rewritten.push_str(&format!("Host: {host_port}\r\n"));
    }
    rewritten.push_str("\r\n");

    Ok(HttpRequest::Plain {
        target,
        rewritten_head: rewritten.into_bytes(),
    })
}

async fn reply_http(client: &mut Client, code: u16) -> io::Result<()> {
    if code == 200 {
        return client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await;
    }
    let (reason, extra) = match code {
        400 => ("Bad Request", ""),
        403 => ("Forbidden", ""),
        405 => ("Method Not Allowed", "Allow: CONNECT\r\n"),
        407 => (
            "Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"AvenRoute\"\r\n",
        ),
        431 => ("Request Header Fields Too Large", ""),
        504 => ("Gateway Timeout", ""),
        _ => ("Bad Gateway", ""),
    };
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    client.write_all(response.as_bytes()).await?;
    if code == 431 {
        // On Windows a close with unread bytes may reset the connection before
        // the peer sees the error. Send FIN first, then drain a bounded tail.
        client.shutdown().await?;
        let mut tail = client.take(HTTP_HEADER_LIMIT as u64);
        let mut sink = tokio::io::sink();
        let _ = timeout(Duration::from_millis(100), tokio::io::copy(&mut tail, &mut sink)).await;
    }
    Ok(())
}
