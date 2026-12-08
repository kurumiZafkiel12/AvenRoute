//! AnyTLS client framing over an authenticated TLS transport.
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use md5::Md5;
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
    duplex,
};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

use super::tls::BoxStream;

const HEADER_LEN: usize = 7;
const WASTE: u8 = 0;
const SYN: u8 = 1;
const DATA: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const PADDING: u8 = 6;
const SYN_ACK: u8 = 7;
const PING: u8 = 8;
const PONG: u8 = 9;
const SERVER_SETTINGS: u8 = 10;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_IDLE_SESSIONS: usize = 4;
const MAX_PENDING_PONGS: usize = 16;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

const DEFAULT_PADDING: &str = "stop=8\n0=30-30\n1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

#[derive(Clone, Copy)]
enum PaddingStep {
    Check,
    Range(u16, u16),
}

struct PaddingScheme {
    digest: String,
    stop: u32,
    packets: HashMap<u32, Vec<PaddingStep>>,
}

impl PaddingScheme {
    fn parse(data: &[u8]) -> Option<Self> {
        let mut stop = None;
        let mut packets = HashMap::new();
        for line in std::str::from_utf8(data)
            .ok()?
            .lines()
            .filter(|s| !s.is_empty())
        {
            let (key, value) = line.split_once('=')?;
            if key == "stop" {
                stop = Some(value.parse::<u32>().ok()?);
                continue;
            }
            let index = key.parse::<u32>().ok()?;
            let steps = value
                .split(',')
                .map(|step| {
                    if step == "c" {
                        return Some(PaddingStep::Check);
                    }
                    let (start, end) = step.split_once('-')?;
                    let start = start.parse::<u16>().ok()?;
                    let end = end.parse::<u16>().ok()?;
                    (start <= end && end <= 16_350).then_some(PaddingStep::Range(start, end))
                })
                .collect::<Option<Vec<_>>>()?;
            if steps.len() > 16 || packets.len() >= 64 {
                return None;
            }
            packets.insert(index, steps);
        }
        Some(Self {
            digest: format!("{:x}", Md5::digest(data)),
            stop: stop?,
            packets,
        })
    }

    fn steps(&self, packet: u32) -> &[PaddingStep] {
        self.packets
            .get(&packet)
            .filter(|_| packet < self.stop)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

pub(super) struct Client {
    idle: Mutex<Vec<oneshot::Sender<Flow>>>,
    padding: Mutex<Arc<PaddingScheme>>,
}

impl Client {
    pub(super) fn new() -> Self {
        Self {
            idle: Mutex::new(Vec::new()),
            padding: Mutex::new(Arc::new(
                PaddingScheme::parse(DEFAULT_PADDING.as_bytes()).unwrap(),
            )),
        }
    }

    pub(super) fn reuse(&self, address: &[u8]) -> Option<BoxStream> {
        let mut idle = self.idle.lock().unwrap();
        while let Some(sender) = idle.pop() {
            let (local, flow) = Flow::new(address);
            if sender.send(flow).is_ok() {
                return Some(Box::new(local));
            }
        }
        None
    }

    pub(super) async fn start(
        self: &Arc<Self>,
        mut stream: BoxStream,
        password: &str,
        address: &[u8],
    ) -> io::Result<BoxStream> {
        let padding = self.padding.lock().unwrap().clone();
        let auth_padding = match padding.steps(0).first() {
            Some(PaddingStep::Range(start, end)) => random_size(*start, *end),
            _ => 0,
        };
        let mut auth = Vec::with_capacity(34 + auth_padding);
        auth.extend_from_slice(&Sha256::digest(password.as_bytes()));
        auth.extend_from_slice(&(auth_padding as u16).to_be_bytes());
        auth.resize(34 + auth_padding, 0);
        timeout(OPEN_TIMEOUT, async {
            stream.write_all(&auth).await?;
            stream.flush().await
        })
        .await??;

        let (local, flow) = Flow::new(address);
        let (reader, writer) = tokio::io::split(stream);
        let session = Session {
            reader: FrameReader {
                stream: reader,
                input: BytesMut::with_capacity(8192),
            },
            writer: FrameWriter::new(writer, padding),
            next_id: 1,
            peer_v2: false,
        };
        tokio::spawn(session.run(Arc::downgrade(self), flow));
        Ok(Box::new(local))
    }

    fn register_idle(&self) -> Option<oneshot::Receiver<Flow>> {
        let mut idle = self.idle.lock().unwrap();
        idle.retain(|sender| !sender.is_closed());
        if idle.len() >= MAX_IDLE_SESSIONS {
            return None;
        }
        let (sender, receiver) = oneshot::channel();
        idle.push(sender);
        Some(receiver)
    }
}

struct Flow {
    address: Vec<u8>,
    bridge: DuplexStream,
    error: oneshot::Sender<io::Error>,
}

impl Flow {
    fn new(address: &[u8]) -> (ClientStream, Self) {
        let (local, bridge) = duplex(32 * 1024);
        let (error, receiver) = oneshot::channel();
        (
            ClientStream {
                local,
                error: receiver,
            },
            Self {
                address: address.to_vec(),
                bridge,
                error,
            },
        )
    }
}

struct ClientStream {
    local: DuplexStream,
    error: oneshot::Receiver<io::Error>,
}

impl AsyncRead for ClientStream {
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

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.local).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_shutdown(cx)
    }
}

struct Session {
    reader: FrameReader,
    writer: FrameWriter,
    next_id: u32,
    peer_v2: bool,
}

struct Frame {
    command: u8,
    id: u32,
    body: Bytes,
}

impl Session {
    async fn run(mut self, client: Weak<Client>, mut flow: Flow) {
        loop {
            let id = self.next_id;
            let Some(next_id) = id.checked_add(1) else {
                return;
            };
            self.next_id = next_id;
            if let Err(err) = self.relay(&client, id, &mut flow).await {
                let _ = flow.error.send(err);
                return;
            }
            drop(flow);
            let Some(receiver) = client.upgrade().and_then(|pool| pool.register_idle()) else {
                return;
            };
            match timeout(IDLE_TIMEOUT, self.idle(&client, receiver)).await {
                Ok(Ok(next)) => flow = next,
                _ => return,
            }
        }
    }

    async fn idle(
        &mut self,
        client: &Weak<Client>,
        mut receiver: oneshot::Receiver<Flow>,
    ) -> io::Result<Flow> {
        loop {
            tokio::select! {
                next = &mut receiver => return next.map_err(|_| io::ErrorKind::BrokenPipe.into()),
                frame = self.reader.read() => {
                    if let Some(id) = self.control(client, frame?)? {
                        let mut reply = Vec::new();
                        append_frame(&mut reply, PONG, id, &[]);
                        self.writer.enqueue(&mut reply);
                        self.writer.drain().await?;
                    }
                }
            }
        }
    }

    async fn relay(&mut self, client: &Weak<Client>, id: u32, flow: &mut Flow) -> io::Result<()> {
        let opened = Instant::now();
        let mut frame = Vec::with_capacity(128 + flow.address.len());
        if id == 1 {
            let settings = format!(
                "v=2\nclient=avenroute/{}\npadding-md5={}",
                env!("CARGO_PKG_VERSION"),
                self.writer.padding.digest,
            );
            append_frame(&mut frame, SETTINGS, 0, settings.as_bytes());
        }
        append_frame(&mut frame, SYN, id, &[]);
        append_frame(&mut frame, DATA, id, &flow.address);
        self.writer.enqueue(&mut frame);
        timeout(OPEN_TIMEOUT, self.writer.drain()).await??;

        let (mut local_read, mut local_write) = tokio::io::split(&mut flow.bridge);
        let mut data = [0; 8192];
        let mut downstream = Bytes::new();
        let mut acknowledged = false;
        let mut local_closed = false;
        let mut pending_pongs = VecDeque::new();
        loop {
            if !self.writer.is_pending() {
                if let Some(peer_id) = pending_pongs.pop_front() {
                    frame.clear();
                    append_frame(&mut frame, PONG, peer_id, &[]);
                    self.writer.enqueue(&mut frame);
                } else if local_closed && downstream.is_empty() {
                    frame.clear();
                    append_frame(&mut frame, FIN, id, &[]);
                    self.writer.enqueue(&mut frame);
                    return self.writer.drain().await;
                }
            }
            tokio::select! {
                frame = self.reader.read(), if downstream.is_empty() => {
                    let frame = frame?;
                    match (frame.command, frame.id == id) {
                        (DATA, true) => downstream = frame.body,
                        (FIN, true) => {
                            if self.peer_v2 && !acknowledged {
                                return Err(io::Error::other("AnyTLS peer closed before acknowledging stream"));
                            }
                            // Complete any partially transmitted frame before the session is reused.
                            return self.writer.drain().await;
                        }
                        (SYN_ACK, true) if frame.body.is_empty() => acknowledged = true,
                        (SYN_ACK, true) => return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "AnyTLS peer rejected stream")),
                        _ => {
                            if let Some(peer_id) = self.control(client, frame)? {
                                if pending_pongs.len() == MAX_PENDING_PONGS {
                                    return Err(io::Error::new(io::ErrorKind::InvalidData, "too many queued AnyTLS heartbeats"));
                                }
                                pending_pongs.push_back(peer_id);
                            }
                        }
                    }
                }
                result = self.writer.drain(), if self.writer.is_pending() => result?,
                n = local_write.write(&downstream), if !downstream.is_empty() => {
                    let n = n?;
                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    downstream.advance(n);
                }
                n = local_read.read(&mut data), if !local_closed && !self.writer.is_pending() => {
                    let n = n?;
                    if n == 0 {
                        local_closed = true;
                        continue;
                    }
                    frame.clear();
                    append_frame(&mut frame, DATA, id, &data[..n]);
                    self.writer.enqueue(&mut frame);
                }
                _ = sleep_until(opened + OPEN_TIMEOUT), if self.peer_v2 && !acknowledged => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "AnyTLS peer did not acknowledge stream"));
                }
            }
        }
    }

    fn control(&mut self, client: &Weak<Client>, frame: Frame) -> io::Result<Option<u32>> {
        match frame.command {
            ALERT => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "AnyTLS peer rejected session",
                ));
            }
            PADDING => {
                if let Some((client, padding)) =
                    client.upgrade().zip(PaddingScheme::parse(&frame.body))
                {
                    let padding = Arc::new(padding);
                    *client.padding.lock().unwrap() = padding.clone();
                    self.writer.padding = padding;
                }
            }
            PING => return Ok(Some(frame.id)),
            SERVER_SETTINGS => {
                self.peer_v2 = std::str::from_utf8(&frame.body)
                    .unwrap_or_default()
                    .lines()
                    .find_map(|line| line.strip_prefix("v=")?.parse::<u8>().ok())
                    .is_some_and(|version| version >= 2);
            }
            WASTE | DATA | FIN | SYN_ACK | PONG => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown AnyTLS server command",
                ));
            }
        }
        Ok(None)
    }
}

struct FrameReader {
    stream: ReadHalf<BoxStream>,
    input: BytesMut,
}

impl FrameReader {
    // Keep partial frames across select cancellation when local traffic wins.
    async fn read(&mut self) -> io::Result<Frame> {
        loop {
            if self.input.len() >= HEADER_LEN {
                let len = usize::from(u16::from_be_bytes([self.input[5], self.input[6]]));
                if self.input.len() >= HEADER_LEN + len {
                    let mut frame = self.input.split_to(HEADER_LEN + len).freeze();
                    let command = frame.get_u8();
                    let id = frame.get_u32();
                    frame.advance(2);
                    return Ok(Frame {
                        command,
                        id,
                        body: frame,
                    });
                }
            }
            if self.stream.read_buf(&mut self.input).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "AnyTLS session closed",
                ));
            }
        }
    }
}

struct FrameWriter {
    stream: WriteHalf<BoxStream>,
    padding: Arc<PaddingScheme>,
    packet: u32,
    buffer: Vec<u8>,
    boundaries: VecDeque<usize>,
    offset: usize,
    deadline: Option<Instant>,
}

impl FrameWriter {
    fn new(stream: WriteHalf<BoxStream>, padding: Arc<PaddingScheme>) -> Self {
        Self {
            stream,
            padding,
            packet: 1,
            buffer: Vec::new(),
            boundaries: VecDeque::new(),
            offset: 0,
            deadline: None,
        }
    }

    fn is_pending(&self) -> bool {
        self.deadline.is_some()
    }

    fn enqueue(&mut self, frame: &mut Vec<u8>) {
        debug_assert!(!self.is_pending());
        self.buffer.clear();
        std::mem::swap(&mut self.buffer, frame);
        self.offset = 0;
        self.deadline = Some(Instant::now() + WRITE_TIMEOUT);

        let packet = self.packet;
        self.packet = packet.saturating_add(1);
        let mut end = 0;
        for step in self.padding.steps(packet) {
            let remaining = self.buffer.len() - end;
            match *step {
                PaddingStep::Check if remaining == 0 => break,
                PaddingStep::Check => {}
                PaddingStep::Range(min, max) => {
                    let size = random_size(min, max);
                    if remaining >= size {
                        end += size;
                    } else {
                        let waste = size - remaining;
                        if waste >= HEADER_LEN || remaining == 0 {
                            let padding = waste.saturating_sub(HEADER_LEN);
                            self.buffer.push(WASTE);
                            self.buffer.extend_from_slice(&0u32.to_be_bytes());
                            self.buffer
                                .extend_from_slice(&(padding as u16).to_be_bytes());
                            self.buffer.resize(self.buffer.len() + padding, 0);
                        }
                        end = self.buffer.len();
                    }
                    self.boundaries.push_back(end);
                }
            }
        }
    }

    async fn drain(&mut self) -> io::Result<()> {
        let Some(deadline) = self.deadline else {
            return Ok(());
        };
        timeout_at(deadline, self.write_pending()).await?
    }

    // A cancelled select branch must resume at the last accepted byte.
    async fn write_pending(&mut self) -> io::Result<()> {
        while self.offset < self.buffer.len() {
            let end = self
                .boundaries
                .front()
                .copied()
                .unwrap_or(self.buffer.len());
            if self.offset == end {
                self.boundaries.pop_front();
                continue;
            }
            let n = self.stream.write(&self.buffer[self.offset..end]).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.offset += n;
        }
        self.stream.flush().await?;
        self.boundaries.clear();
        self.deadline = None;
        Ok(())
    }
}

// SOCKS domain address for the UoT v2 service. Its port is reserved and must be zero.
pub(super) const UDP_ADDRESS: &[u8] = b"\x03\x17sp.v2.udp-over-tcp.arpa\0\0";

pub(super) async fn exchange_udp(
    mut stream: BoxStream,
    target: &crate::route::Target,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    let size = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut request = vec![1]; // Connected UoT v2 request.
    super::socks5::encode_socks_addr(&mut request, target)?;
    request.extend_from_slice(&size.to_be_bytes());
    request.extend_from_slice(data);
    timeout(Duration::from_secs(8), async {
        stream.write_all(&request).await?;
        stream.flush().await?;
        let size = stream.read_u16().await?;
        let mut reply = vec![0; usize::from(size)];
        stream.read_exact(&mut reply).await?;
        Ok(reply)
    })
    .await?
}

fn random_size(min: u16, max: u16) -> usize {
    usize::from(rand::thread_rng().gen_range(min..=max))
}

fn append_frame(buf: &mut Vec<u8>, command: u8, id: u32, data: &[u8]) {
    buf.push(command);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_peer_data_while_transport_write_is_backpressured() {
        timeout(Duration::from_secs(2), async {
            let client = Arc::new(Client::new());
            *client.padding.lock().unwrap() = Arc::new(PaddingScheme::parse(b"stop=0").unwrap());
            let (transport, mut peer) = duplex(128);
            let task = tokio::spawn(async move {
                let mut auth = [0; 34];
                peer.read_exact(&mut auth).await.unwrap();
                for command in [SETTINGS, SYN, DATA] {
                    assert_eq!(peer.read_u8().await.unwrap(), command);
                    let _ = peer.read_u32().await.unwrap();
                    let len = peer.read_u16().await.unwrap();
                    peer.read_exact(&mut vec![0; usize::from(len)])
                        .await
                        .unwrap();
                }

                // Wait until the client has started writing, then fill the opposite ring.
                assert_eq!(peer.read_u8().await.unwrap(), DATA);
                assert_eq!(peer.read_u32().await.unwrap(), 1);
                let len = peer.read_u16().await.unwrap();
                assert_eq!(len, 4096);
                let mut down = Vec::new();
                append_frame(&mut down, DATA, 1, &[0x52; 4096]);
                peer.write_all(&down).await.unwrap();

                let mut up = vec![0; usize::from(len)];
                peer.read_exact(&mut up).await.unwrap();
                assert_eq!(up, [0x55; 4096]);
            });
            let mut stream = client
                .start(Box::new(transport), "test", &[1, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            stream.write_all(&[0x55; 4096]).await.unwrap();
            let mut reply = [0; 4096];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [0x52; 4096]);
            task.await.unwrap();
        })
        .await
        .expect("AnyTLS read stalled behind an outbound write");
    }

    #[tokio::test]
    async fn reuses_authenticated_session_after_fragmented_reply() {
        timeout(Duration::from_secs(3), async {
            let client = Arc::new(Client::new());
            let (client_io, mut server) = duplex(16 * 1024);
            let task = tokio::spawn(async move {
                let mut hash = [0; 32];
                server.read_exact(&mut hash).await.unwrap();
                assert_eq!(&hash[..], &Sha256::digest(b"test password")[..]);
                let padding = server.read_u16().await.unwrap();
                assert_eq!(padding, 30);
                server
                    .read_exact(&mut vec![0; usize::from(padding)])
                    .await
                    .unwrap();
                let mut settings_seen = false;
                let mut syn = None;
                for expected_id in 1..=2 {
                    loop {
                        let command = server.read_u8().await.unwrap();
                        let id = server.read_u32().await.unwrap();
                        let len = server.read_u16().await.unwrap();
                        let mut body = vec![0; usize::from(len)];
                        server.read_exact(&mut body).await.unwrap();
                        match command {
                            SETTINGS => {
                                assert!(!settings_seen);
                                settings_seen = true;
                            }
                            SYN => {
                                assert!(settings_seen);
                                syn = Some(id);
                            }
                            DATA => {
                                assert_eq!(Some(id), syn);
                                assert_eq!(id, expected_id);
                                assert_eq!(body, [1, 127, 0, 0, 1, 0, expected_id as u8]);
                                break;
                            }
                            WASTE => {}
                            _ => panic!("unexpected client command"),
                        }
                    }
                    let mut frames = Vec::new();
                    if expected_id == 1 {
                        append_frame(&mut frames, SERVER_SETTINGS, 0, b"v=2");
                    }
                    append_frame(&mut frames, SYN_ACK, expected_id, &[]);
                    append_frame(&mut frames, DATA, expected_id, b"reply");
                    append_frame(&mut frames, FIN, expected_id, &[]);
                    for chunk in frames.chunks(2) {
                        server.write_all(chunk).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                }
            });

            let mut first = client
                .start(
                    Box::new(client_io),
                    "test password",
                    &[1, 127, 0, 0, 1, 0, 1],
                )
                .await
                .unwrap();
            let mut reply = Vec::new();
            first.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
            let mut second = loop {
                if let Some(stream) = client.reuse(&[1, 127, 0, 0, 1, 0, 2]) {
                    break stream;
                }
                tokio::task::yield_now().await;
            };
            reply.clear();
            second.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
            task.await.unwrap();
        })
        .await
        .expect("AnyTLS session did not complete");
    }
}
