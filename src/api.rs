use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

use crate::config::{AppConfig, RouteMode};
use crate::geoip::GeoIpDb;
use crate::inbound::ConnectionTracker;
use crate::outbound::OutboundManager;
use crate::provider::{BlockingWork, LoadedProviders, read_bounded_text};
use crate::route::Router;

const MAX_API_REQ: usize = 65536;
const MAX_API_CLIENTS: usize = 32;
const API_READ_TIMEOUT: Duration = Duration::from_secs(5);
const API_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const API_RELOAD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONFIG_BYTES: usize = 8 * 1024 * 1024;

pub struct ApiState {
    pub router: Arc<RwLock<Arc<Router>>>,
    pub health_check_reload: Arc<tokio::sync::Notify>,
    pub tracker: Arc<ConnectionTracker>,
    pub secret: Option<String>,
    pub allow_lan: bool,
    pub mixed_port: u16,
    pub socks_port: u16,
    pub http_port: u16,
    pub source_format: RwLock<String>,
    pub warnings: RwLock<Vec<String>>,
    pub blocked_local_ports: Vec<u16>,
    #[cfg(windows)]
    pub active_tun: Option<crate::config::TunConfig>,
}

impl ApiState {
    pub fn current_router(&self) -> Arc<Router> {
        self.router.read().unwrap().clone()
    }
}

pub fn validate_bind(addr: SocketAddr, secret: Option<&str>) -> io::Result<()> {
    if addr.ip().to_canonical().is_loopback() || secret.is_some_and(|s| !s.trim().is_empty()) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("external-controller {addr} requires a nonblank secret for a non-loopback bind"),
    ))
}

pub async fn serve(listener: TcpListener, state: Arc<ApiState>) -> io::Result<()> {
    validate_bind(listener.local_addr()?, state.secret.as_deref())?;
    let reload_slot = Arc::new(Semaphore::new(1));
    serve_clients(listener, MAX_API_CLIENTS, move |stream| {
        let state = Arc::clone(&state);
        let reload_slot = Arc::clone(&reload_slot);
        async move {
            let _ = handle_client(stream, state, reload_slot, API_READ_TIMEOUT).await;
        }
    })
    .await
}

async fn serve_clients<F>(
    listener: TcpListener,
    max_clients: usize,
    mut handle: impl FnMut(TcpStream) -> F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = clients.join_next(), if !clients.is_empty() => {},
            accepted = listener.accept(), if clients.len() < max_clients => {
                let (stream, _) = accepted?;
                clients.spawn(handle(stream));
            }
        }
    }
}

pub fn bind_info(addr: SocketAddr) -> String {
    format!("http://{addr}")
}

async fn handle_client(
    mut stream: TcpStream,
    state: Arc<ApiState>,
    reload_slot: Arc<Semaphore>,
    read_timeout: Duration,
) -> io::Result<()> {
    // Only a bodyless, explicitly opted-in poll can retain the connection.
    // Parse and authenticate each subsequent request independently.
    let mut poll_count = 0;
    let mut buf = vec![0u8; MAX_API_REQ];
    loop {
        // Headers and body share one deadline; progress does not extend it.
        let deadline = Instant::now() + read_timeout;
        let mut total = 0usize;
        let mut header_end = None;

        while total < buf.len() {
            let start = total.saturating_sub(3);
            let n = read_before(&mut stream, &mut buf[total..], deadline).await?;
            if n == 0 {
                break;
            }
            total += n;
            if let Some(pos) = find_header_end(&buf[start..total]) {
                header_end = Some(start + pos);
                break;
            }
        }

        let Some(hend) = header_end else {
            return Ok(());
        };

        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        if !matches!(req.parse(&buf[..hend]), Ok(httparse::Status::Complete(_))) {
            return write_json(&mut stream, 400, &json!({ "message": "malformed HTTP request" })).await;
        }
        let content_len = match request_content_length(req.headers) {
            Ok(len) => len,
            Err(message) => return write_json(&mut stream, 400, &json!({ "message": message })).await,
        };
        if content_len > MAX_API_REQ - hend {
            return write_json(&mut stream, 413, &json!({ "message": "request too large" })).await;
        }

        let method = req.method.unwrap_or("GET").to_owned();
        let full_path = req.path.unwrap_or("/").to_owned();
        let origin = req
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("Origin"))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .map(str::trim)
            .filter(|o| is_loopback_origin(o))
            .map(str::to_owned);

        // CORS preflight (only reflect loopback origins)
        if method == "OPTIONS" {
            return write_empty_cors(&mut stream, 204, origin.as_deref()).await;
        }

        // Secret authentication
        if let Some(secret) = &state.secret {
            let expected = format!("Bearer {secret}");
            let header_ok = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("Authorization"))
                .and_then(|h| std::str::from_utf8(h.value).ok())
                .is_some_and(|v| v.trim() == expected);
            let query_ok = extract_query_param(&full_path, "token").is_some_and(|t| t == *secret);
            if !header_ok && !query_ok {
                return write_json(&mut stream, 401, &json!({ "message": "Unauthorized" })).await;
            }
        }

        if method == "GET" && full_path == "/connections" && total == hend && content_len == 0 &&
            poll_count < 256 && req.version == Some(1) &&
            req.headers.iter().any(|h| h.name.eq_ignore_ascii_case("X-Kazenlo-Poll") && h.value == b"1") &&
            !req.headers.iter().any(|h| h.name.eq_ignore_ascii_case("Connection") && h.value.eq_ignore_ascii_case(b"close")) {
            let snapshot = state.tracker.snapshot();
            write_response(&mut stream, 200, &snapshot, "keep-alive").await?;
            poll_count += 1;
            let mut next = [0u8; 1];
            if timeout(Duration::from_secs(10), stream.peek(&mut next)).await?? == 0 {
                return Ok(());
            }
            continue;
        }
        // Read body if Content-Length is present. Never dispatch a truncated body.
        while total < hend + content_len {
            let n = read_before(&mut stream, &mut buf[total..hend + content_len], deadline).await?;
            if n == 0 {
                return write_json(&mut stream, 400, &json!({ "message": "incomplete HTTP body" })).await;
            }
            total += n;
        }
        let body = &buf[hend..hend + content_len];

        let (path, query) = match full_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (full_path.as_str(), ""),
        };

        return match (method.as_str(), path) {
            ("GET", "/") => {
                write_json(&mut stream, 200, &json!({ "hello": "avenroute" })).await
            }
            ("GET", "/version") => {
                write_json(
                    &mut stream,
                    200,
                    &json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "meta": true,
                        "core": "AvenRoute",
                    }),
                )
                .await
            }
            ("GET", "/configs") => {
                let router = state.current_router();
                let fmt = state.source_format.read().map(|s| s.clone()).unwrap_or_default();
                let warns = state.warnings.read().map(|w| w.clone()).unwrap_or_default();
                write_json(
                    &mut stream,
                    200,
                    &json!({
                        "port": state.http_port,
                        "socks-port": state.socks_port,
                        "mixed-port": state.mixed_port,
                        "allow-lan": state.allow_lan,
                        "mode": router.mode().as_str(),
                        "source-format": fmt,
                        "strict-routing": router.strict_routing(),
                        "warnings": warns,
                    }),
                )
                .await
            }
            ("PATCH", "/configs") => {
                let router = state.current_router();
                if let Ok(payload) = serde_json::from_slice::<Value>(body)
                    && let Some(mode_str) = payload.get("mode").and_then(Value::as_str)
                    && let Some(mode) = RouteMode::parse(mode_str)
                {
                    router.set_mode(mode);
                    return write_empty(&mut stream, 204).await;
                }
                write_json(&mut stream, 400, &json!({ "message": "invalid config patch" })).await
            }
            ("PUT", "/configs") => {
                let path_opt = serde_json::from_slice::<Value>(body)
                    .ok()
                    .and_then(|v| v.get("path").and_then(Value::as_str).map(PathBuf::from));
                let Some(cfg_path) = path_opt else {
                    return write_json(&mut stream, 400, &json!({ "message": "missing config `path`" })).await;
                };
                let Ok(permit) = reload_slot.try_acquire_owned() else {
                    return write_json(&mut stream, 503, &json!({ "message": "config reload already in progress" })).await;
                };
                let work = BlockingWork::for_reload(permit);
                let current = state.current_router();
                let deadline = Instant::now() + API_RELOAD_TIMEOUT;
                let result = timeout_at(
                    deadline,
                    reload_router_from_path(cfg_path, &state, current, &work),
                )
                .await;
                let reply = match result {
                    _ if Instant::now() >= deadline => (504, Some("config reload timed out".to_owned())),
                    Ok(Ok((new_router, fmt, warns))) => {
                        if let Ok(mut guard) = state.router.write() {
                            *guard = new_router;
                            state.health_check_reload.notify_one();
                        }
                        if let Ok(mut f) = state.source_format.write() {
                            *f = fmt;
                        }
                        if let Ok(mut w) = state.warnings.write() {
                            *w = warns;
                        }
                        (204, None)
                    }
                    Ok(Err(err)) => {
                        (400, Some(format!("reload failed: {err}")))
                    }
                    Err(_) => (504, Some("config reload timed out".to_owned())),
                };
                // Hold the slot through publication, not through the socket write.
                drop(work);
                match reply {
                    (status, None) => write_empty(&mut stream, status).await,
                    (status, Some(message)) => write_json(&mut stream, status, &json!({ "message": message })).await,
                }
            }
            ("GET", "/proxies") => {
                let snap = state.current_router().outbounds().snapshot_proxies();
                write_json(&mut stream, 200, &snap).await
            }
            ("GET", "/rules/diagnose") => {
                let host=extract_query_param(query,"host").unwrap_or_default();
                let port=extract_query_param(query,"port").unwrap_or_else(||"443".into()).parse::<u16>().unwrap_or(0);
                let udp=extract_query_param(query,"network").is_some_and(|s|s.eq_ignore_ascii_case("udp"));
                match crate::route::Target::new(&host,port) {
                    Ok(target) if port>0 && !host.is_empty()=>{
                        let snap=state.current_router().diagnose(&target,udp).await;
                        write_json(&mut stream,200,&snap).await
                    }
                    _=>write_json(&mut stream,400,&json!({"message":"invalid domain, IP or port"})).await
                }
            }
            ("GET", "/rules") => {
                let snap = state.current_router().snapshot_rules();
                write_json(&mut stream, 200, &snap).await
            }
            ("GET", "/connections") => {
                let snap = state.tracker.snapshot();
                write_json(&mut stream, 200, &snap).await
            }
            ("DELETE", "/connections") => {
                state.tracker.clear_active();
                write_empty(&mut stream, 204).await
            }
            _ if path.starts_with("/proxies/") => {
                let router = state.current_router();
                let rest = &path["/proxies/".len()..];
                if let Some(raw_name) = rest.strip_suffix("/delay") {
                    let name = url_decode(raw_name);
                    let url = extract_query_param(query, "url")
                        .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_owned());
                    let timeout_ms = extract_query_param(query, "timeout")
                        .and_then(|t| t.parse::<u64>().ok())
                        .unwrap_or(5000);
                    match router
                        .outbounds()
                        .test_delay(&name, &url, timeout_ms)
                        .await
                    {
                        Ok(delay) => write_json(&mut stream, 200, &json!({ "delay": delay })).await,
                        Err(err) => {
                            eprintln!("[delay] `{name}` failed: {err}");
                            write_json(&mut stream, 504, &json!({ "message": err.to_string() })).await
                        }
                    }
                } else {
                    let name = url_decode(rest);
                    match method.as_str() {
                        "GET" => match router.outbounds().snapshot_proxy(&name) {
                            Some(v) => write_json(&mut stream, 200, &v).await,
                            None => {
                                write_json(&mut stream, 404, &json!({ "message": "proxy not found" }))
                                    .await
                            }
                        },
                        "PUT" => {
                            let selected = serde_json::from_slice::<Value>(body)
                                .ok()
                                .and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_owned));
                            match selected {
                                Some(target) => {
                                    match router.outbounds().select_proxy(&name, &target) {
                                        Ok(()) => write_empty(&mut stream, 204).await,
                                        Err(err) => {
                                            write_json(
                                                &mut stream,
                                                400,
                                                &json!({ "message": err.to_string() }),
                                            )
                                            .await
                                        }
                                    }
                                }
                                None => {
                                    write_json(
                                        &mut stream,
                                        400,
                                        &json!({ "message": "missing `name` field" }),
                                    )
                                    .await
                                }
                            }
                        }
                        _ => write_json(&mut stream, 405, &json!({ "message": "method not allowed" })).await,
                    }
                }
            }
            _ => write_json(&mut stream, 404, &json!({ "message": "not found" })).await,
        };
    }
}

async fn reload_router_from_path(
    path: PathBuf,
    state: &ApiState,
    current: Arc<Router>,
    work: &BlockingWork,
) -> io::Result<(Arc<Router>, String, Vec<String>)> {
    let previous = Arc::clone(&current);
    let (cfg, path) = work.run(move || {
        let source = read_bounded_text(&path, MAX_CONFIG_BYTES)?;
        let cfg = crate::config::load_config(Some(&path), &source)?;
        previous.outbounds().dns().validate_reload(&cfg.dns)?;
        Ok((cfg, path))
    }).await?;
    let base_dir = path.parent();
    let providers = crate::provider::load_all_with_work(
        &cfg.proxy_providers,
        &cfg.rule_providers,
        base_dir,
        cfg.strict_routing,
        work,
    )
    .await?;
    // Reload replaces the routing policy, not the live adapter or OS routes.
    #[cfg(windows)]
    let cfg = if let Some(active) = &state.active_tun {
        let mut cfg = cfg;
        let warnings = crate::tun::validate_capture(active, &cfg, &providers.proxy_sets, false).await?;
        cfg.warnings.extend(warnings);
        cfg
    } else {
        cfg
    };
    let blocked_local_ports = state.blocked_local_ports.clone();
    work.run(move || build_reload_router(cfg, providers, path.parent(), blocked_local_ports, current)).await
}

fn build_reload_router(
    cfg: AppConfig,
    providers: LoadedProviders,
    base_dir: Option<&Path>,
    blocked_local_ports: Vec<u16>,
    current: Arc<Router>,
) -> io::Result<(Arc<Router>, String, Vec<String>)> {
    let policy_warnings = cfg.validate_policy_outbounds(&providers.proxy_sets)?;
    let dns = Arc::new(current.outbounds().dns().reconfigure(&cfg.dns, &providers.rule_sets, base_dir)?);
    let geoip = Arc::new(GeoIpDb::load(cfg.mmdb_path.as_deref(), base_dir));
    let global_target = if cfg
        .proxy_groups
        .iter()
        .any(|g| g.name.eq_ignore_ascii_case("GLOBAL"))
    {
        "GLOBAL".to_owned()
    } else if let Some(first) = cfg.proxy_groups.first() {
        first.name.clone()
    } else {
        cfg.default_target.clone()
    };
    let sites = crate::route::Sites::load(&cfg, base_dir, &providers.rule_sets);
    let outbounds = Arc::new(OutboundManager::new(
        cfg.proxies,
        &providers.proxy_sets,
        cfg.proxy_groups,
        Arc::clone(&dns),
        blocked_local_ports,
    ));
    let router = Arc::new(Router::new(
        cfg.rules,
        &providers.rule_sets,
        cfg.default_target,
        global_target,
        cfg.mode,
        Arc::clone(&outbounds),
        geoip,
        cfg.strict_routing, sites,
    )?);
    let mut warnings = cfg.warnings;
    warnings.extend(policy_warnings);
    warnings.extend(dns.warnings.clone());
    warnings.extend(providers.warnings);
    warnings.extend(outbounds.warnings.clone());
    warnings.extend(router.warnings.clone());
    Ok((router, cfg.source_format, warnings))
}

fn request_content_length(headers: &[httparse::Header<'_>]) -> Result<usize, &'static str> {
    let mut length = None;
    for header in headers {
        if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            return Err("unsupported Transfer-Encoding");
        }
        if !header.name.eq_ignore_ascii_case("Content-Length") {
            continue;
        }
        if length.is_some() {
            return Err("duplicate Content-Length");
        }
        let value = std::str::from_utf8(header.value)
            .map_err(|_| "invalid Content-Length")?
            .trim_matches([' ', '\t']);
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid Content-Length");
        }
        length = Some(value.parse().map_err(|_| "invalid Content-Length")?);
    }
    Ok(length.unwrap_or(0))
}

async fn read_before(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
    timeout_at(deadline, stream.read(buf)).await?
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn extract_query_param(query_or_path: &str, key: &str) -> Option<String> {
    let query = query_or_path
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or(query_or_path);
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(url_decode(v));
        }
    }
    None
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_loopback_origin(origin: &str) -> bool {
    let lower = origin.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
        || lower.starts_with("https://127.0.0.1")
        || lower.starts_with("https://localhost")
        || lower.starts_with("https://[::1]")
}

async fn write_json(stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
    write_response(stream, status, value, "close").await
}

async fn write_response(stream: &mut TcpStream, status: u16, value: &Value, connection: &str) -> io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let reason = status_reason(status);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: {connection}\r\n\r\n",
        body.len()
    );
    timeout(API_WRITE_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&body).await
    })
    .await?
}

async fn write_empty(stream: &mut TcpStream, status: u16) -> io::Result<()> {
    write_empty_cors(stream, status, None).await
}

async fn write_empty_cors(
    stream: &mut TcpStream,
    status: u16,
    allow_origin: Option<&str>,
) -> io::Result<()> {
    let reason = status_reason(status);
    let cors = match allow_origin {
        Some(origin) => format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
             Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
        ),
        None => String::new(),
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         {cors}\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    timeout(API_WRITE_TIMEOUT, stream.write_all(head.as_bytes())).await?
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsResolver;

    #[test]
    fn request_content_length_accepts_absent_or_single_decimal_value() {
        assert_eq!(request_content_length(&[]), Ok(0));
        for (value, expected) in [(b"0".as_slice(), 0), (b"\t0042 ", 42)] {
            assert_eq!(
                request_content_length(&[httparse::Header {
                    name: "content-length",
                    value,
                }]),
                Ok(expected)
            );
        }
    }

    #[test]
    fn request_content_length_rejects_invalid_values() {
        let overflow = format!("{}0", usize::MAX);
        for value in [
            b"".as_slice(),
            b"+1",
            b"-1",
            b"1, 1",
            b"\xff",
            overflow.as_bytes(),
        ] {
            assert_eq!(
                request_content_length(&[httparse::Header {
                    name: "Content-Length",
                    value,
                }]),
                Err("invalid Content-Length"),
                "{value:?}"
            );
        }
    }

    #[test]
    fn request_content_length_rejects_duplicate_headers() {
        assert_eq!(
            request_content_length(&[
                httparse::Header {
                    name: "Content-Length",
                    value: b"0",
                },
                httparse::Header {
                    name: "content-length",
                    value: b"0",
                },
            ]),
            Err("duplicate Content-Length")
        );
    }

    #[test]
    fn request_content_length_rejects_transfer_encoding() {
        assert_eq!(
            request_content_length(&[httparse::Header {
                name: "transfer-encoding",
                value: b"chunked",
            }]),
            Err("unsupported Transfer-Encoding")
        );
    }

    #[test]
    fn controller_bind_requires_nonblank_secret_off_loopback() {
        for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[2001:db8::1]:0", "[::ffff:192.0.2.1]:0"] {
            let addr = addr.parse().unwrap();
            for secret in [None, Some(""), Some(" \t\n")] {
                assert_eq!(
                    validate_bind(addr, secret).unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            assert!(validate_bind(addr, Some("configured-secret")).is_ok());
        }
    }

    #[test]
    fn controller_bind_keeps_loopback_available_without_secret() {
        for addr in ["127.0.0.1:0", "127.0.0.2:0", "[::1]:0", "[::ffff:127.0.0.1]:0"] {
            assert!(validate_bind(addr.parse().unwrap(), None).is_ok(), "{addr}");
        }
    }

    fn test_state() -> Arc<ApiState> {
        let dns = Arc::new(DnsResolver::new(&Default::default()));
        let outbounds = Arc::new(OutboundManager::new(
            vec![], &Default::default(), vec![], dns, vec![],
        ));
        let router = Arc::new(Router::new(
            vec![], &Default::default(), "DIRECT".into(), "DIRECT".into(),
            RouteMode::Rule, outbounds, Arc::new(GeoIpDb::load(None, None)), false, crate::route::Sites::default(),
        ).unwrap());
        Arc::new(ApiState {
            router: Arc::new(RwLock::new(router)),
            health_check_reload: Arc::new(tokio::sync::Notify::new()),
            tracker: Arc::new(ConnectionTracker::new()),
            secret: None,
            allow_lan: false,
            mixed_port: 0,
            socks_port: 0,
            http_port: 0,
            source_format: RwLock::new(String::new()),
            warnings: RwLock::new(vec![]),
            blocked_local_ports: vec![],
            #[cfg(windows)]
            active_tun: None,
        })
    }

    async fn client_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (client, listener.accept().await.unwrap().0)
    }

    async fn controller_request(request: &str, state: Arc<ApiState>, slot: Arc<Semaphore>) -> String {
        let (mut client, server) = client_pair().await;
        client.write_all(request.as_bytes()).await.unwrap();
        timeout(Duration::from_secs(2), handle_client(server, state, slot, API_READ_TIMEOUT))
            .await.unwrap().unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    }

    fn reload_request(path: &Path) -> String {
        let body = json!({"path": path}).to_string();
        format!("PUT /configs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    #[tokio::test]
    async fn reload_validates_before_replacing_live_policy() {
        let path = std::env::temp_dir().join(format!("avenroute-{:016x}.yaml", rand::random::<u64>()));
        let state = test_state();
        let slot = Arc::new(Semaphore::new(1));
        let original = state.current_router();
        let request = reload_request(&path);
        let group = "{name: G, type: select, proxies: [DIRECT]}";
        std::fs::write(&path, format!("proxy-groups: [{group},{group}]")).unwrap();
        let reply = controller_request(&request, state.clone(), slot.clone()).await;
        assert!(reply.contains("400 Bad Request") && reply.contains("duplicate"), "{reply}");
        assert!(Arc::ptr_eq(&original, &state.current_router()));
        #[cfg(windows)]
        {
            let mut captured = test_state();
            Arc::get_mut(&mut captured).unwrap().active_tun = Some(serde_yaml::from_str(
                "auto-route: true\nroute-address: [203.0.113.0/24]").unwrap());
            std::fs::write(&path, "tun: {enable: false}\nrules: ['IP-CIDR,203.0.113.0/25,DIRECT']").unwrap();
            let reply = controller_request(&request, captured, slot.clone()).await;
            assert!(reply.contains("400 Bad Request") && reply.contains("DIRECT"), "{reply}");
        }
        std::fs::write(&path, "rules: ['DOMAIN,example.org,missing']").unwrap();
        let reply = controller_request(&request, state.clone(), slot).await;
        std::fs::remove_file(path).unwrap();
        assert!(reply.contains("204 No Content"), "{reply}");
        assert!(state.warnings.read().unwrap().iter().any(|w| w.contains("missing")));
    }

    #[tokio::test]
    async fn reload_admission_stays_held_until_timed_out_work_exits() {
        let slot = Arc::new(Semaphore::new(1));
        let work = BlockingWork::for_reload(Arc::clone(&slot).try_acquire_owned().unwrap());
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut pending = Box::pin(work.run(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(())
        }));
        tokio::select! {
            result = &mut pending => panic!("blocking work completed early: {result:?}"),
            entered = entered_rx => entered.unwrap(),
        }
        assert!(timeout(Duration::from_millis(20), &mut pending).await.is_err());
        drop(pending);
        drop(work);
        let state = test_state();
        let reply = controller_request(&reload_request(Path::new("unused.yaml")), Arc::clone(&state), Arc::clone(&slot)).await;
        assert!(reply.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "{reply}");
        let reply = controller_request("GET /version HTTP/1.1\r\n\r\n", state, Arc::clone(&slot)).await;
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        release_tx.send(()).unwrap();
        assert!(timeout(Duration::from_secs(2), slot.acquire()).await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn reload_requires_a_bounded_regular_config_file() {
        let path = std::env::temp_dir().join(format!("avenroute-reload-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&path).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let config_path = path.join("config.yaml");
        let state = test_state();
        let original = state.current_router();
        let slot = Arc::new(Semaphore::new(1));
        let reply = controller_request(&reload_request(&path), Arc::clone(&state), Arc::clone(&slot)).await;
        assert!(reply.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{reply}");
        assert!(reply.contains("expected a regular file"), "{reply}");

        std::fs::File::create(&config_path).unwrap().set_len(MAX_CONFIG_BYTES as u64 + 1).unwrap();
        let reply = controller_request(&reload_request(&config_path), Arc::clone(&state), Arc::clone(&slot)).await;
        assert!(reply.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{reply}");
        assert!(reply.contains(&format!("file exceeds {MAX_CONFIG_BYTES} bytes")), "{reply}");
        assert!(Arc::ptr_eq(&original, &state.current_router()));

        std::fs::write(path.join("domains.txt"), "blocked.test\n").unwrap();
        std::fs::write(&config_path, "mode: direct\nrule-providers:\n  local:\n    type: file\n    behavior: domain\n    path: domains.txt\nrules:\n  - RULE-SET,local,REJECT\n").unwrap();
        let reply = controller_request(&reload_request(&config_path), Arc::clone(&state), slot).await;
        assert!(reply.starts_with("HTTP/1.1 204 No Content\r\n"), "{reply}");
        assert!(!Arc::ptr_eq(&original, &state.current_router()));
        assert_eq!(state.current_router().mode().as_str(), "direct");
        assert!(state.current_router().snapshot_rules()["rules"]
            .as_array().unwrap().iter()
            .any(|rule| rule["type"] == "RuleSet" && rule["payload"] == "local"));
    }

    #[tokio::test]
    async fn request_read_deadline_bounds_headers_and_body() {
        for request in [
            &b"GET / HTTP/1.1\r\n"[..],
            &b"PATCH /configs HTTP/1.1\r\nContent-Length: 2\r\n\r\n{"[..],
        ] {
            let (mut client, server) = client_pair().await;
            client.write_all(request).await.unwrap();
            let err = timeout(
                Duration::from_secs(2),
                handle_client(server, test_state(), Arc::new(Semaphore::new(1)), Duration::from_millis(30)),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn listener_defers_acceptance_until_a_handler_slot_is_free() {
        use tokio::sync::{Semaphore, mpsc};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (entered, mut admissions) = mpsc::unbounded_channel();
        let finish = Arc::new(Semaphore::new(0));
        let server = tokio::spawn(serve_clients(listener, 1, {
            let finish = Arc::clone(&finish);
            move |stream| {
                entered.send(()).unwrap();
                let finish = Arc::clone(&finish);
                async move {
                    finish.acquire().await.unwrap().forget();
                    drop(stream);
                }
            }
        }));

        let _first = TcpStream::connect(addr).await.unwrap();
        timeout(Duration::from_secs(2), admissions.recv()).await.unwrap().unwrap();
        let _second = TcpStream::connect(addr).await.unwrap();
        assert!(timeout(Duration::from_millis(30), admissions.recv()).await.is_err());
        finish.add_permits(1);
        timeout(Duration::from_secs(2), admissions.recv()).await.unwrap().unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn delay_probe_can_outlast_the_controller_read_budget() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", upstream.local_addr().unwrap());
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut probe = tokio::io::BufReader::new(&mut stream);
            use tokio::io::AsyncBufReadExt;
            loop {
                let mut line = String::new();
                assert_ne!(probe.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" { break; }
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
            stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        });
        let (mut client, server) = client_pair().await;
        let request = format!("GET /proxies/DIRECT/delay?url={url}&timeout=2000 HTTP/1.1\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        timeout(Duration::from_secs(3), handle_client(server, test_state(), Arc::new(Semaphore::new(1)), Duration::from_millis(250)))
            .await.unwrap().unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("\"delay\":"), "{response}");
        upstream.await.unwrap();
    }
}
