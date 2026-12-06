use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::RouteMode;
use crate::inbound::ConnectionTracker;
use crate::route::Router;

const MAX_API_REQ: usize = 65536;

pub struct ApiState {
    pub router: Arc<Router>,
    pub tracker: Arc<ConnectionTracker>,
    pub secret: Option<String>,
    pub allow_lan: bool,
    pub mixed_port: u16,
    pub socks_port: u16,
    pub http_port: u16,
}

pub async fn serve(listener: TcpListener, state: Arc<ApiState>) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_client(stream, state).await;
        });
    }
}

pub fn bind_info(addr: SocketAddr) -> String {
    format!("http://{addr}")
}

async fn handle_client(mut stream: TcpStream, state: Arc<ApiState>) -> io::Result<()> {
    let mut buf = vec![0u8; MAX_API_REQ];
    let mut total = 0usize;
    let mut header_end = None;

    while total < buf.len() {
        let n = stream.read(&mut buf[total..]).await?;
        if n == 0 {
            break;
        }
        total += n;
        if let Some(pos) = find_header_end(&buf[..total]) {
            header_end = Some(pos);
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

    let method = req.method.unwrap_or("GET").to_owned();
    let full_path = req.path.unwrap_or("/").to_owned();

    // CORS preflight
    if method == "OPTIONS" {
        return write_empty(&mut stream, 204).await;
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

    // Read body if Content-Length is present
    let content_len: usize = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("Content-Length"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
        .min(MAX_API_REQ.saturating_sub(hend));

    while total < hend + content_len {
        let n = stream.read(&mut buf[total..hend + content_len]).await?;
        if n == 0 {
            break;
        }
        total += n;
    }
    let body = &buf[hend..total.min(hend + content_len)];

    let (path, query) = match full_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (full_path.as_str(), ""),
    };

    match (method.as_str(), path) {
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
            write_json(
                &mut stream,
                200,
                &json!({
                    "port": state.http_port,
                    "socks-port": state.socks_port,
                    "mixed-port": state.mixed_port,
                    "allow-lan": state.allow_lan,
                    "mode": state.router.mode().as_str(),
                }),
            )
            .await
        }
        ("PATCH", "/configs") => {
            if let Ok(payload) = serde_json::from_slice::<Value>(body)
                && let Some(mode_str) = payload.get("mode").and_then(Value::as_str)
                && let Some(mode) = RouteMode::parse(mode_str)
            {
                state.router.set_mode(mode);
                return write_empty(&mut stream, 204).await;
            }
            write_json(&mut stream, 400, &json!({ "message": "invalid config patch" })).await
        }
        ("GET", "/proxies") => {
            let snap = state.router.outbounds().snapshot_proxies();
            write_json(&mut stream, 200, &snap).await
        }
        ("GET", "/rules") => {
            let snap = state.router.snapshot_rules();
            write_json(&mut stream, 200, &snap).await
        }
        ("GET", "/connections") => {
            let snap = state.tracker.snapshot();
            write_json(&mut stream, 200, &snap).await
        }
        _ if path.starts_with("/proxies/") => {
            let rest = &path["/proxies/".len()..];
            if let Some(raw_name) = rest.strip_suffix("/delay") {
                let name = url_decode(raw_name);
                let url = extract_query_param(query, "url")
                    .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_owned());
                let timeout_ms = extract_query_param(query, "timeout")
                    .and_then(|t| t.parse::<u64>().ok())
                    .unwrap_or(5000);
                match state
                    .router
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
                    "GET" => match state.router.outbounds().snapshot_proxy(&name) {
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
                                match state.router.outbounds().select_proxy(&name, &target) {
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
    }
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

async fn write_json(stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let reason = status_reason(status);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await
}

async fn write_empty(stream: &mut TcpStream, status: u16) -> io::Result<()> {
    let reason = status_reason(status);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}
