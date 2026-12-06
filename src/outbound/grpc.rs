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
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h2 handshake failed: {e}")))?;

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
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("gRPC send_request: {e}")))?;

    let response = response_fut
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("gRPC response error: {e}")))?;
    if !response.status().is_success() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("gRPC upstream returned HTTP {}", response.status()),
        ));
    }

    Ok(Box::new(GrpcByteStream {
        send: send_stream,
        recv: response.into_body(),
        raw_in: BytesMut::new(),
        plain_out: Vec::new(),
        plain_pos: 0,
    }))
}

struct GrpcByteStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    raw_in: BytesMut,
    plain_out: Vec<u8>,
    plain_pos: usize,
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

            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    this.raw_in.extend_from_slice(&chunk);
                    let _ = this.recv.flow_control().release_capacity(len);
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
        let chunk_len = buf.len().min(16384);
        let frame = encode_gun_frame(&buf[..chunk_len]);
        this.send.reserve_capacity(frame.len());
        match this.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "gRPC send stream closed",
                )));
            }
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
            }
            Poll::Ready(Some(Ok(_cap))) => {
                this.send
                    .send_data(frame, false)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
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
