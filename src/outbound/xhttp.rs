//! XHTTP over one HTTP/2 connection.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use h2::client::{ResponseFuture, SendRequest};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderMap, Method, Request, Uri};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::timeout;
use uuid::Uuid;

use crate::config::XHttpOpts;

use super::tls::BoxStream;

const TIMEOUT: Duration = Duration::from_secs(10);
const CHUNK: usize = 4096;

#[derive(Clone, Copy)]
enum Mode {
    PacketUp,
    StreamUp,
    StreamOne,
}

struct Requests {
    authority: Authority,
    path: String,
    query: String,
    scheme: &'static str,
    headers: HeaderMap,
}

impl Requests {
    fn new(host: &str, opts: &XHttpOpts, tls: bool) -> io::Result<Self> {
        let host = opts.host.as_deref().unwrap_or(host);
        let authority = host
            .parse::<Authority>()
            .map_err(|_| invalid("invalid XHTTP host"))?;
        if authority.as_str().contains('@') {
            return Err(invalid("invalid XHTTP host"));
        }
        let raw = opts.path.as_deref().unwrap_or("/");
        let path = if raw.starts_with('/') {
            raw.to_owned()
        } else {
            format!("/{raw}")
        };
        let parsed = path
            .parse::<PathAndQuery>()
            .map_err(|_| invalid("invalid XHTTP path"))?;
        let mut path = parsed.path().to_owned();
        if !path.ends_with('/') {
            path.push('/');
        }
        let mut query = parsed.query().unwrap_or("").to_owned();
        if query
            .split('&')
            .any(|p| p == "x_padding" || p.starts_with("x_padding="))
        {
            return Err(invalid("XHTTP padding is set via x-padding-bytes"));
        }
        let padding = usize::from(opts.padding.unwrap_or(256));
        if padding > 4096 {
            return Err(invalid("XHTTP padding exceeds 4096 bytes"));
        }
        if padding != 0 {
            if !query.is_empty() {
                query.push('&');
            }
            query.push_str("x_padding=");
            query.extend(std::iter::repeat_n('X', padding));
        }

        let mut headers = HeaderMap::new();
        for (name, value) in &opts.headers {
            let name = name
                .parse::<http::HeaderName>()
                .map_err(|_| invalid("invalid XHTTP header name"))?;
            if matches!(
                name.as_str(),
                "host" | "connection" | "upgrade" | "transfer-encoding" | "content-length"
            ) {
                return Err(invalid("XHTTP controls its host and framing headers"));
            }
            let value = value
                .parse::<http::HeaderValue>()
                .map_err(|_| invalid("invalid XHTTP header value"))?;
            headers.insert(name, value);
        }
        let scheme = if tls { "https" } else { "http" };
        Ok(Self {
            authority,
            path,
            query,
            scheme,
            headers,
        })
    }

    fn build(&self, method: Method, suffix: &str) -> io::Result<Request<()>> {
        let mut path = format!("{}{suffix}", self.path);
        if !self.query.is_empty() {
            path.push('?');
            path.push_str(&self.query);
        }
        let uri = Uri::builder()
            .scheme(self.scheme)
            .authority(self.authority.clone())
            .path_and_query(path)
            .build()
            .map_err(|_| invalid("invalid XHTTP request URI"))?;
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .body(())
            .map_err(io::Error::other)?;
        *request.headers_mut() = self.headers.clone();
        Ok(request)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

type Upload = h2::SendStream<Bytes>;

enum Uplink {
    Stream(Upload, Option<ResponseFuture>),
    Packets {
        sender: SendRequest<Bytes>,
        requests: Requests,
        session: String,
    },
}

pub(super) async fn wrap_xhttp(
    stream: BoxStream,
    server_name: &str,
    options: Option<&XHttpOpts>,
    tls: bool,
) -> io::Result<BoxStream> {
    let default = XHttpOpts::default();
    let opts = options.unwrap_or(&default);
    let mode = match opts.mode.as_deref().unwrap_or("auto").trim() {
        "" | "auto" | "packet-up" => Mode::PacketUp,
        "stream-up" => Mode::StreamUp,
        "stream-one" => Mode::StreamOne,
        _ => return Err(invalid("unsupported XHTTP mode")),
    };
    let requests = Requests::new(server_name, opts, tls)?;

    let (sender, connection) = timeout(TIMEOUT, h2::client::handshake(stream))
        .await?
        .map_err(io::Error::other)?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut sender = timeout(TIMEOUT, sender.ready())
        .await?
        .map_err(io::Error::other)?;
    let (downlink, uplink) = if matches!(mode, Mode::StreamOne) {
        let request = requests.build(Method::POST, "")?;
        let (response, send) = sender
            .send_request(request, false)
            .map_err(io::Error::other)?;
        (response, Uplink::Stream(send, None))
    } else {
        let session = Uuid::from_bytes(rand::random()).to_string();
        let request = requests.build(Method::GET, &session)?;
        let (downlink, _) = sender
            .send_request(request, true)
            .map_err(io::Error::other)?;
        let uplink = if matches!(mode, Mode::StreamUp) {
            let mut sender = timeout(TIMEOUT, sender.ready())
                .await?
                .map_err(io::Error::other)?;
            let request = requests.build(Method::POST, &session)?;
            let (ack, send) = sender
                .send_request(request, false)
                .map_err(io::Error::other)?;
            Uplink::Stream(send, Some(ack))
        } else {
            Uplink::Packets {
                sender,
                requests,
                session,
            }
        };
        (downlink, uplink)
    };

    let packet_mode = matches!(mode, Mode::PacketUp);
    let (local, bridge) = tokio::io::duplex(32 * 1024);
    let (send_error, error) = oneshot::channel();
    tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(bridge);
        let transfer = async {
            let up = upload(uplink, &mut read);
            let down = download(downlink, &mut write);
            tokio::pin!(up, down);
            tokio::select! {
                result = &mut down => result,
                result = &mut up => {
                    result?;
                    if packet_mode { timeout(TIMEOUT, &mut down).await? } else { down.await }
                }
            }
        };
        if let Err(error) = transfer.await {
            let _ = send_error.send(error);
        }
    });
    Ok(Box::new(XHttpStream { local, error }))
}

async fn upload(uplink: Uplink, read: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    match uplink {
        Uplink::Stream(mut send, ack) => {
            let send_body = async {
                let mut buffer = [0; CHUNK];
                loop {
                    let n = read.read(&mut buffer).await?;
                    if n == 0 {
                        return send.send_data(Bytes::new(), true).map_err(io::Error::other);
                    }
                    send_bytes(&mut send, Bytes::copy_from_slice(&buffer[..n]), false).await?;
                }
            };
            tokio::try_join!(send_body, async {
                if let Some(response) = ack {
                    drain_response(response).await?;
                }
                Ok::<_, io::Error>(())
            })?;
        }
        Uplink::Packets {
            mut sender,
            requests,
            session,
        } => {
            let mut seq = 0u64;
            let mut buffer = [0; CHUNK];
            loop {
                let n = read.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
                let request = requests.build(Method::POST, &format!("{session}/{seq}"))?;
                seq = seq
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("XHTTP sequence exhausted"))?;
                sender = timeout(TIMEOUT, async {
                    let mut ready = sender.ready().await.map_err(io::Error::other)?;
                    let (response, mut send) = ready
                        .send_request(request, false)
                        .map_err(io::Error::other)?;
                    send_bytes(&mut send, Bytes::copy_from_slice(&buffer[..n]), true).await?;
                    drain_response(response).await?;
                    Ok::<_, io::Error>(ready)
                })
                .await??;
            }
        }
    }
    Ok(())
}

async fn send_bytes(send: &mut Upload, mut bytes: Bytes, end_stream: bool) -> io::Result<()> {
    while !bytes.is_empty() {
        send.reserve_capacity(bytes.len());
        let cap = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP upload closed"))?
            .map_err(io::Error::other)?;
        let n = cap.min(bytes.len());
        if n != 0 {
            let chunk = bytes.split_to(n);
            send.send_data(chunk, end_stream && bytes.is_empty())
                .map_err(io::Error::other)?;
        }
    }
    Ok(())
}

async fn checked_response(future: ResponseFuture) -> io::Result<h2::RecvStream> {
    let response = timeout(TIMEOUT, future).await?.map_err(io::Error::other)?;
    if !response.status().is_success() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("XHTTP upstream returned HTTP {}", response.status()),
        ));
    }
    Ok(response.into_body())
}

async fn drain_response(future: ResponseFuture) -> io::Result<()> {
    let mut response = checked_response(future).await?;
    while let Some(data) = response.data().await {
        let data = data.map_err(io::Error::other)?;
        response
            .flow_control()
            .release_capacity(data.len())
            .map_err(io::Error::other)?;
    }
    Ok(())
}

async fn download(future: ResponseFuture, write: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    let mut response = checked_response(future).await?;
    while let Some(data) = response.data().await {
        let data = data.map_err(io::Error::other)?;
        write.write_all(&data).await?;
        response
            .flow_control()
            .release_capacity(data.len())
            .map_err(io::Error::other)?;
    }
    Ok(())
}

struct XHttpStream {
    local: DuplexStream,
    error: oneshot::Receiver<io::Error>,
}

impl AsyncRead for XHttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let remaining = buf.remaining();
        ready!(Pin::new(&mut self.local).poll_read(cx, buf))?;
        if remaining != 0
            && before == buf.filled().len()
            && let Ok(error) = self.error.try_recv()
        {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for XHttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.local).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_shutdown(cx)
    }
}
