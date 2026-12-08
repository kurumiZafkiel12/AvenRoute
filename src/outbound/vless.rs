use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::config::{GrpcOpts, RealityOpts, WsOpts};
use crate::outbound::grpc::wrap_grpc;
use crate::outbound::reality::{connect_reality, connect_reality_stream};
use crate::outbound::tls::{BoxStream, wrap_tls, wrap_ws};
use crate::outbound::vision::{FLOW, VisionStream};
use crate::route::Target;

enum VlessReadState {
    Header { buf: [u8; 2], pos: usize },
    Addons { remaining: usize },
    Streaming,
}

pub(super) struct VlessStream<S> {
    pub(super) inner: S,
    read_state: VlessReadState,
}

impl<S> VlessStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            read_state: VlessReadState::Header {
                buf: [0u8; 2],
                pos: 0,
            },
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.read_state {
                VlessReadState::Streaming => {
                    return Pin::new(&mut this.inner).poll_read(cx, out);
                }
                VlessReadState::Header { buf, pos } => {
                    while *pos < 2 {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                *pos += n;
                            }
                        }
                    }
                    if buf[0] != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported VLESS response version {}", buf[0]),
                        )));
                    }
                    let addons_len = usize::from(buf[1]);
                    if addons_len == 0 {
                        this.read_state = VlessReadState::Streaming;
                    } else {
                        this.read_state = VlessReadState::Addons {
                            remaining: addons_len,
                        };
                    }
                }
                VlessReadState::Addons { remaining } => {
                    let mut discard = [0u8; 256];
                    while *remaining > 0 {
                        let chunk = (*remaining).min(discard.len());
                        let mut rb = ReadBuf::new(&mut discard[..chunk]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated VLESS response addons",
                                    )));
                                }
                                *remaining -= n;
                            }
                        }
                    }
                    this.read_state = VlessReadState::Streaming;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn connect_vless_over(
    mut stream: BoxStream,
    server: &str,
    uuid_str: &str,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    network: Option<&str>,
    ws_opts: Option<&WsOpts>,
    grpc_opts: Option<&GrpcOpts>,
    reality_opts: Option<&RealityOpts>,
    vision: bool,
    target: &Target,
) -> io::Result<BoxStream> {
    let uuid = Uuid::parse_str(uuid_str.trim()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid VLESS UUID: {e}"),
        )
    })?;

    let server_name = sni.unwrap_or(server);
    let is_grpc = network.is_some_and(|n| n.eq_ignore_ascii_case("grpc"));
    let effective_alpn: Vec<String> = if alpn.is_empty() && is_grpc {
        vec!["h2".to_owned()]
    } else {
        alpn.to_vec()
    };

    let req = encode_request(uuid, target, vision)?;
    if vision {
        let ropts = reality_opts.ok_or_else(|| io::Error::other("Vision requires REALITY"))?;
        let pubkey = ropts
            .public_key
            .as_deref()
            .ok_or_else(|| io::Error::other("Vision requires a REALITY public key"))?;
        let reality = connect_reality_stream(
            stream,
            server_name,
            pubkey,
            ropts.short_id.as_deref(),
            &effective_alpn,
        )
        .await?;
        return Ok(Box::new(VisionStream::new(
            VlessStream::new(reality),
            *uuid.as_bytes(),
            req,
        )));
    }
    if let Some(ropts) = reality_opts
        && let Some(pubkey) = ropts.public_key.as_deref()
    {
        stream = connect_reality(
            stream,
            server_name,
            pubkey,
            ropts.short_id.as_deref(),
            &effective_alpn,
        )
        .await?;
    } else if use_tls {
        stream = wrap_tls(stream, server_name, skip_cert_verify, &effective_alpn).await?;
    }

    if network.is_some_and(|n| n.eq_ignore_ascii_case("ws")) {
        let path = ws_opts.and_then(|o| o.path.as_deref()).unwrap_or("/");
        let empty = std::collections::HashMap::new();
        let headers = ws_opts.map(|o| &o.headers).unwrap_or(&empty);
        let ws_host = headers
            .get("Host")
            .or_else(|| headers.get("host"))
            .map(String::as_str)
            .unwrap_or(server_name);
        stream = wrap_ws(stream, ws_host, path, headers).await?;
    } else if is_grpc {
        let svc = grpc_opts
            .and_then(|g| g.grpc_service_name.as_deref())
            .unwrap_or("GunService");
        stream = wrap_grpc(stream, server_name, svc).await?;
    }

    stream.write_all(&req).await?;
    stream.flush().await?;
    Ok(Box::new(VlessStream::new(stream)))
}

fn encode_request(uuid: Uuid, target: &Target, vision: bool) -> io::Result<Vec<u8>> {
    let mut req = Vec::with_capacity(64);
    req.push(0x00); // Version 0
    req.extend_from_slice(uuid.as_bytes());
    if vision {
        req.extend_from_slice(&[(FLOW.len() + 2) as u8, 0x0a, FLOW.len() as u8]);
        req.extend_from_slice(FLOW.as_bytes());
    } else {
        req.push(0x00);
    }
    req.push(0x01); // Command = TCP
    req.extend_from_slice(&target.port().to_be_bytes());
    match target.ip() {
        Some(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            req.push(0x03);
            req.extend_from_slice(&v6.octets());
        }
        None => {
            let domain_str = target.host_str();
            let domain = domain_str.as_bytes();
            if domain.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VLESS domain exceeds 255 bytes",
                ));
            }
            req.push(0x02);
            req.push(domain.len() as u8);
            req.extend_from_slice(domain);
        }
    }

    Ok(req)
}
