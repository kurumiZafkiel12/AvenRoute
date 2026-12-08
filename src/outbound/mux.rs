//! VMess Mux.Cool TCP sub-connections.
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::{interval, timeout};

use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::route::Target;

use super::{tls::BoxStream, vmess};

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEPALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const CHUNK: usize = 4096;
const MAX_SESSIONS: usize = 16;
const IDLE: Duration = Duration::from_secs(30);

type Routes = Arc<Mutex<HashMap<u16, mpsc::Sender<Reply>>>>;

enum Reply {
    Data(Vec<u8>),
    End(Vec<u8>),
    Error,
}

struct Carrier {
    frames: mpsc::Sender<Vec<u8>>,
    routes: Routes,
    next_id: u16,
}

#[derive(Default)]
pub(super) struct Client(AsyncMutex<Vec<Carrier>>);

impl Client {
    pub(super) async fn connect(
        &self,
        cfg: &ProxyConfig,
        target: &Target,
        dns: &DnsResolver,
    ) -> io::Result<BoxStream> {
        let mut carriers = self.0.lock().await;
        carriers.retain(|carrier| !carrier.frames.is_closed());
        let spare = carriers.iter_mut().find(|carrier| {
            carrier.next_id < u16::MAX && carrier.routes.lock().unwrap().len() < MAX_SESSIONS
        });
        let carrier = match spare {
            Some(carrier) => carrier,
            None => {
                let stream = timeout(Duration::from_secs(10), vmess::open_mux(cfg, dns)).await??;
                carriers.push(Carrier::new(stream));
                carriers.last_mut().unwrap()
            }
        };
        carrier.connect(target).await
    }
}

impl Carrier {
    fn new(stream: BoxStream) -> Self {
        let (frames, mut pending) = mpsc::channel::<Vec<u8>>(64);
        let routes = Routes::default();
        let replies = Arc::clone(&routes);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(stream);
            let transmit = async {
                while let Some(frame) = pending.recv().await {
                    write.write_all(&frame).await?;
                    write.flush().await?;
                }
                Ok::<_, io::Error>(())
            };
            let receive = receive(&mut read, &replies);
            let reap = async {
                let mut ticks = interval(IDLE);
                ticks.tick().await;
                let mut idle = false;
                loop {
                    ticks.tick().await;
                    let empty = replies.lock().unwrap().is_empty();
                    if idle && empty {
                        break;
                    }
                    idle = empty;
                }
            };
            tokio::select! { _ = transmit => {}, _ = receive => {}, _ = reap => {} }
            replies.lock().unwrap().clear();
        });
        Self {
            frames,
            routes,
            next_id: 1,
        }
    }

    async fn connect(&mut self, target: &Target) -> io::Result<BoxStream> {
        let id = self.next_id;
        let mut meta = vec![1]; // TCP
        vmess::encode_destination(&mut meta, target)?;
        let (tx, mut downstream) = mpsc::channel(16);
        let permit = timeout(Duration::from_secs(10), self.frames.reserve())
            .await?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "VMess Mux carrier closed"))?;
        self.next_id += 1;
        self.routes.lock().unwrap().insert(id, tx);
        permit.send(frame(id, NEW, &meta, &[]));

        let (local, bridge) = tokio::io::duplex(32 * 1024);
        let routes = Arc::clone(&self.routes);
        let frames = self.frames.clone();
        tokio::spawn(async move {
            let (mut from_local, mut to_local) = tokio::io::split(bridge);
            let up = async {
                let mut buffer = [0; CHUNK];
                loop {
                    let n = from_local.read(&mut buffer).await?;
                    if n == 0 {
                        return Ok::<_, io::Error>(());
                    }
                    frames
                        .send(frame(id, KEEP, &[], &buffer[..n]))
                        .await
                        .map_err(io::Error::other)?;
                }
            };
            let down = async {
                while let Some(reply) = downstream.recv().await {
                    match reply {
                        Reply::Data(payload) => to_local.write_all(&payload).await?,
                        Reply::End(payload) => return to_local.write_all(&payload).await,
                        Reply::Error => return Ok(()),
                    }
                }
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "VMess Mux downlink closed",
                ))
            };
            let notify = tokio::select! {
                _ = up => true,
                result = down => result.is_err(),
            };
            routes.lock().unwrap().remove(&id);
            if notify {
                let _ = timeout(
                    Duration::from_secs(5),
                    frames.send(frame(id, END, &[], &[])),
                )
                .await;
            }
        });
        Ok(Box::new(local))
    }
}

fn frame(id: u16, status: u8, extra: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + extra.len() + payload.len());
    frame.extend_from_slice(&(4 + extra.len() as u16).to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(&[status, u8::from(!payload.is_empty())]);
    frame.extend_from_slice(extra);
    if !payload.is_empty() {
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
    }
    frame
}

async fn receive(read: &mut (impl AsyncRead + Unpin), routes: &Routes) -> io::Result<()> {
    loop {
        let len = usize::from(read.read_u16().await?);
        if !(4..=512).contains(&len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VMess Mux metadata length",
            ));
        }
        let mut meta = [0; 512];
        read.read_exact(&mut meta[..len]).await?;
        let id = u16::from_be_bytes([meta[0], meta[1]]);
        let (status, options) = (meta[2], meta[3]);
        let mut payload = Vec::new();
        if options & DATA != 0 {
            payload.resize(usize::from(read.read_u16().await?), 0);
            read.read_exact(&mut payload).await?;
        }
        if status == KEEPALIVE {
            continue;
        }
        let reply = match status {
            KEEP | END if options & ERROR != 0 => Reply::Error,
            KEEP => Reply::Data(payload),
            END => Reply::End(payload),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected VMess Mux status",
                ));
            }
        };
        let mut routes = routes.lock().unwrap();
        if let Some(channel) = routes.get(&id) {
            let failed = channel.try_send(reply).is_err();
            if failed || status == END || options & ERROR != 0 {
                routes.remove(&id);
            }
        }
    }
}
