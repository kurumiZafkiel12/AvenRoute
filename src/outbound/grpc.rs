use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request, Uri};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::outbound::tls::BoxStream;

/// Wrap an underlying stream (TCP or TLS/Reality) into a V2Ray/Xray/Mihomo Gun gRPC byte stream.
pub async fn wrap_grpc(
    stream: BoxStream,
    host: &str,
    service_name: &str,
) -> io::Result<BoxStream> {
    let (mut send_req, conn) = h2::client::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("h2 handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let clean_service = service_name.trim().trim_matches('/');
    let path = if clean_service.is_empty() {
        "/GunService/Tun".to_owned()
    } else {
        format!("/{clean_service}/Tun")
    };

    let uri = Uri::builder()
        .scheme("https")
        .authority(host)
        .path_and_query(path)
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid gRPC URI: {e}")))?;

    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("gRPC request build: {e}")))?;

    let (response_fut, send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| io::Error::other(format!("gRPC send_request: {e}")))?;

    // Some servers defer their response headers until the first request DATA.
    // Never block the writer on headers. Drop the waiter with the stream.
    let (mut tx, headers) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let result = tokio::select! {
            _ = tx.closed() => return,
            response = response_fut => response,
        };
        let result = match result {
            Ok(r) if r.status().is_success() => Ok(r.into_body()),
            Ok(r) => Err(io::Error::new(io::ErrorKind::ConnectionRefused,
                format!("gRPC upstream returned HTTP {}", r.status()))),
            Err(e) => Err(io::Error::other(format!("gRPC response error: {e}"))),
        };
        let _ = tx.send(result);
    });

    Ok(Box::new(GrpcByteStream {
        send: send_stream,
        recv: ResponseState::Waiting(headers),
        raw_in: BytesMut::new(),
        plain_out: Vec::new(),
        plain_pos: 0,
    }))
}

struct GrpcByteStream {
    send: h2::SendStream<Bytes>,
    recv: ResponseState,
    raw_in: BytesMut,
    plain_out: Vec<u8>,
    plain_pos: usize,
}

enum ResponseState {
    Waiting(tokio::sync::oneshot::Receiver<io::Result<h2::RecvStream>>),
    Ready(h2::RecvStream),
    Failed(io::Error),
}

impl ResponseState {
    fn poll_headers(&mut self, cx: Option<&mut Context<'_>>) -> Poll<io::Result<&mut h2::RecvStream>> {
        if let Self::Waiting(rx) = self {
            // try_recv does not replace a split reader's registered waker.
            let result = if let Some(cx) = cx {
                std::task::ready!(Pin::new(rx).poll(cx)).ok()
            } else {
                use tokio::sync::oneshot::error::TryRecvError;
                match rx.try_recv() {
                    Ok(value) => Some(value),
                    Err(TryRecvError::Empty) => return Poll::Pending,
                    Err(TryRecvError::Closed) => None,
                }
            };
            *self = match result {
                Some(Ok(stream)) => Self::Ready(stream),
                Some(Err(e)) => Self::Failed(e),
                None => Self::Failed(io::Error::other("gRPC response task stopped")),
            };
        }
        match self {
            Self::Ready(stream) => Poll::Ready(Ok(stream)),
            Self::Failed(e) => Poll::Ready(Err(io::Error::new(e.kind(), e.to_string()))),
            Self::Waiting(_) => Poll::Pending,
        }
    }
}

fn encode_varint(mut v: usize, out: &mut BytesMut) {
    while v >= 0x80 {
        out.put_u8(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.put_u8(v as u8);
}

fn decode_varint(buf: &[u8]) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate().take(10) {
        val |= usize::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
    }
    None
}

/// Encode raw payload into gRPC length-prefixed Gun protobuf Hunk (field 1 = bytes).
pub fn encode_gun_frame(payload: &[u8]) -> Bytes {
    let mut pb = BytesMut::with_capacity(payload.len() + 12);
    pb.put_u8(0x0A); // protobuf field 1, wire type 2 (length-delimited)
    encode_varint(payload.len(), &mut pb);
    pb.extend_from_slice(payload);

    let mut frame = BytesMut::with_capacity(5 + pb.len());
    frame.put_u8(0x00); // not compressed
    frame.put_u32(pb.len() as u32);
    frame.extend_from_slice(&pb);
    frame.freeze()
}

/// Decode one complete Gun gRPC frame from `buf` if available.
pub fn decode_gun_frame(buf: &mut BytesMut) -> io::Result<Option<Vec<u8>>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if buf.len() < 5 + msg_len {
        return Ok(None);
    }
    let _ = buf.split_to(5);
    let pb = buf.split_to(msg_len);
    if pb.is_empty() {
        return Ok(Some(Vec::new()));
    }
    // Parse protobuf field 1 (tag 0x0A)
    let mut pos = 0;
    let mut result = Vec::new();
    while pos < pb.len() {
        let (tag, n1) = decode_varint(&pb[pos..])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid gRPC protobuf tag"))?;
        pos += n1;
        let wire_type = tag & 0x07;
        let field_num = tag >> 3;
        if wire_type == 2 {
            let (len, n2) = decode_varint(&pb[pos..]).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid gRPC protobuf len")
            })?;
            pos += n2;
            if pos + len > pb.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated gRPC protobuf payload",
                ));
            }
            if field_num == 1 {
                result.extend_from_slice(&pb[pos..pos + len]);
            }
            pos += len;
        } else {
            break;
        }
    }
    Ok(Some(result))
}

impl AsyncRead for GrpcByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain_out.len() {
                let rem = &this.plain_out[this.plain_pos..];
                let n = rem.len().min(buf.remaining());
                buf.put_slice(&rem[..n]);
                this.plain_pos += n;
                if this.plain_pos >= this.plain_out.len() {
                    this.plain_out.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match decode_gun_frame(&mut this.raw_in) {
                Ok(Some(data)) => {
                    if !data.is_empty() {
                        this.plain_out = data;
                        this.plain_pos = 0;
                        continue;
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
                Ok(None) => {}
            }

            let recv = std::task::ready!(this.recv.poll_headers(Some(cx)))?;
            match recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    this.raw_in.extend_from_slice(&chunk);
                    recv.flow_control().release_capacity(len).map_err(io::Error::other)?;
                }
            }
        }
    }
}

impl AsyncWrite for GrpcByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Poll::Ready(Err(e)) = this.recv.poll_headers(None) {
            return Poll::Ready(Err(e));
        }
        let chunk_len = buf.len().min(16384);
        let frame = encode_gun_frame(&buf[..chunk_len]);
        this.send.reserve_capacity(frame.len());
        match this.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "gRPC send stream closed",
                )))
            }
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::other(e)))
            }
            Poll::Ready(Some(Ok(_cap))) => {
                this.send
                    .send_data(frame, false)
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(chunk_len))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = this.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn headers_after_request_data() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, server) = tokio::io::duplex(65536);
        let peer = tokio::spawn(async move {
            let mut session = h2::server::handshake(server).await.unwrap();
            let (req, mut respond) = session.accept().await.unwrap().unwrap();
            let driver = tokio::spawn(async move { while session.accept().await.is_some() {} });
            let frame = req.into_body().data().await.unwrap().unwrap();
            assert_eq!(frame, encode_gun_frame(b"ping"));
            let mut send = respond.send_response(http::Response::new(()), false).unwrap();
            send.send_data(encode_gun_frame(b"pong"), true).unwrap();
            driver.await.unwrap();
        });
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut stream = wrap_grpc(Box::new(client), "localhost", "echo").await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut buf = [0; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
            drop(stream);
            peer.await.unwrap();
        }).await.unwrap();
    }

    #[test]
    fn gun_grpc_frame_roundtrip() {
        let payload = b"vless-over-grpc-payload-12345";
        let frame = encode_gun_frame(payload);
        let mut buf = BytesMut::from(frame.as_ref());
        let decoded = decode_gun_frame(&mut buf).unwrap().unwrap();
        assert_eq!(decoded, payload);
        assert!(buf.is_empty());
    }
}
