//! VLESS Vision framing, independent of the outer TLS transport.

use std::io;

pub(super) const FLOW: &str = "xtls-rprx-vision";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Command {
    Continue,
    End,
    Direct,
}

// The decoder owns at most one frame's metadata; content is copied to the caller.
struct Decoder {
    uuid: [u8; 16],
    prefix: usize,
    header: [u8; 5],
    offset: usize,
    frame: Option<(Command, usize, usize)>,
}

impl Decoder {
    fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            prefix: 0,
            header: [0; 5],
            offset: 0,
            frame: None,
        }
    }

    fn read(&mut self, input: &[u8], out: &mut [u8]) -> io::Result<Progress> {
        let mut p = Progress::default();
        while self.prefix < 16 && p.consumed < input.len() {
            if input[p.consumed] != self.uuid[self.prefix] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Vision UUID prefix",
                ));
            }
            self.prefix += 1;
            p.consumed += 1;
        }
        while p.consumed < input.len() {
            if self.frame.is_none() {
                let n = (5 - self.offset).min(input.len() - p.consumed);
                self.header[self.offset..self.offset + n]
                    .copy_from_slice(&input[p.consumed..p.consumed + n]);
                self.offset += n;
                p.consumed += n;
                if self.offset != 5 {
                    break;
                }
                self.offset = 0;
                let cmd = match self.header[0] {
                    0 => Command::Continue,
                    1 => Command::End,
                    2 => Command::Direct,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid Vision frame command",
                        ));
                    }
                };
                self.frame = Some((
                    cmd,
                    u16::from_be_bytes([self.header[1], self.header[2]]) as usize,
                    u16::from_be_bytes([self.header[3], self.header[4]]) as usize,
                ));
            }
            let (cmd, content, padding) = self.frame.as_mut().unwrap();
            let n = (*content)
                .min(input.len() - p.consumed)
                .min(out.len() - p.produced);
            out[p.produced..p.produced + n].copy_from_slice(&input[p.consumed..p.consumed + n]);
            p.produced += n;
            p.consumed += n;
            *content -= n;
            if *content != 0 {
                break;
            }
            let n = (*padding).min(input.len() - p.consumed);
            p.consumed += n;
            *padding -= n;
            if *padding != 0 {
                break;
            }
            let cmd = *cmd;
            self.frame = None;
            if cmd != Command::Continue {
                p.transition = Some(cmd);
                break;
            }
        }
        Ok(p)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Progress {
    consumed: usize,
    produced: usize,
    transition: Option<Command>,
}

use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::reality::RealityTlsStream;
use super::vless::VlessStream;

pub(super) struct VisionStream {
    stream: VlessStream<RealityTlsStream>,
    decoder: Decoder,
    read_framed: bool,
    read_started: bool,
    pending: Vec<u8>,
    offset: usize,
    first: bool,
}

impl VisionStream {
    pub(super) fn new(
        stream: VlessStream<RealityTlsStream>,
        uuid: [u8; 16],
        request: Vec<u8>,
    ) -> Self {
        Self {
            stream,
            decoder: Decoder::new(uuid),
            read_framed: true,
            read_started: false,
            pending: request,
            offset: 0,
            first: true,
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.pending.len() {
            let n =
                ready!(Pin::new(&mut self.stream).poll_write(cx, &self.pending[self.offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += n;
        }
        self.pending.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }

    fn queue_end(&mut self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(4096);
        let padding = rand::random::<u8>() as usize;
        self.pending.extend_from_slice(&self.decoder.uuid);
        self.pending.push(1); // End padding; retain authenticated outer TLS on writes.
        self.pending.extend_from_slice(&(n as u16).to_be_bytes());
        self.pending
            .extend_from_slice(&(padding as u16).to_be_bytes());
        self.pending.extend_from_slice(&bytes[..n]);
        self.pending.resize(self.pending.len() + padding, 0);
        self.first = false;
        n
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // A server-first application must not wait on a request still queued locally.
        if this.first {
            this.queue_end(&[]);
        }
        if !this.read_started {
            ready!(this.drain(cx))?;
            ready!(Pin::new(&mut this.stream).poll_flush(cx))?;
            this.read_started = true;
        }
        while this.read_framed {
            // Never consume byte(s) beyond the DIRECT marker into the TLS decoder.
            let count = match this.decoder.frame {
                Some((_, n, _)) if n != 0 => n.min(out.remaining()),
                Some((_, _, n)) => n,
                None if this.decoder.prefix < 16 => 16 - this.decoder.prefix,
                None => 5 - this.decoder.offset,
            };
            let mut tmp = [0; 4096];
            let limit = count.min(tmp.len());
            let mut buf = ReadBuf::new(&mut tmp[..limit]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete Vision response",
                )));
            }
            // The decoder cannot produce more bytes than it consumes in this call.
            let capacity = buf.filled().len().min(out.remaining());
            let step = this
                .decoder
                .read(buf.filled(), out.initialize_unfilled_to(capacity))?;
            out.advance(step.produced);
            if let Some(cmd) = step.transition {
                this.read_framed = false;
                this.stream.inner.raw_read = cmd == Command::Direct;
            }
            if step.produced != 0 {
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut this.stream).poll_read(cx, out)
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.first {
            let n = this.queue_end(bytes);
            if let Poll::Ready(Err(e)) = this.drain(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(n));
        }
        ready!(this.drain(cx))?;
        Pin::new(&mut this.stream).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.first {
            this.queue_end(&[]);
        }
        ready!(this.drain(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 16] = [0x42; 16];

    #[test]
    fn fragmented_marker_excludes_coalesced_post_padding_bytes() {
        let mut decoder = Decoder::new(ID);
        let wire = [ID.as_slice(), &[2, 0, 3, 0, 2], b"abc", &[0, 0], b"next"].concat();
        let mut content = Vec::new();
        for (i, b) in wire[..wire.len() - 5].iter().enumerate() {
            let mut out = [0; 1];
            let step = decoder.read(&[*b], &mut out).unwrap();
            assert_eq!(step.consumed, 1, "byte {i}");
            assert_eq!(step.transition, None);
            content.extend_from_slice(&out[..step.produced]);
        }
        assert_eq!(content, b"abc");
        assert_eq!(
            decoder.read(&wire[wire.len() - 5..], &mut [0; 1]).unwrap(),
            Progress {
                consumed: 1,
                produced: 0,
                transition: Some(Command::Direct)
            }
        );
    }
}
