use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpProtocol, Ipv4Cidr, Ipv6Cidr, TcpPacket};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex};
use tokio::task::AbortHandle;

use super::packet::IpPacket;
use crate::ip_device::IpDevice;

const SOCKET_BUFFER: usize = 16 * 1024;
const MAX_FLOWS: usize = 256;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct FlowKey {
    source: SocketAddr,
    destination: SocketAddr,
}

struct Flow {
    socket: SocketHandle,
    bridge: DuplexStream,
    client: Option<DuplexStream>,
    relay: Option<AbortHandle>,
    client_finished: bool,
}

impl Drop for Flow {
    fn drop(&mut self) {
        if let Some(relay) = &self.relay {
            relay.abort();
        }
    }
}

pub(super) struct TcpLayer {
    iface: Interface,
    device: IpDevice,
    sockets: SocketSet<'static>,
    flows: HashMap<FlowKey, Flow>,
}

impl TcpLayer {
    pub(super) fn new(address: Ipv4Addr, address_v6: Option<Ipv6Addr>, mtu: usize) -> Self {
        let mut device = IpDevice::new(mtu);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addresses| {
            addresses.push(Ipv4Cidr::new(address, 32).into()).unwrap();
            if let Some(address_v6) = address_v6 {
                addresses
                    .push(Ipv6Cidr::new(address_v6, 128).into())
                    .unwrap();
            }
        });
        iface.set_any_ip(true);
        iface.routes_mut().add_default_ipv4_route(address).unwrap();
        if let Some(address_v6) = address_v6 {
            iface
                .routes_mut()
                .add_default_ipv6_route(address_v6)
                .unwrap();
        }
        Self {
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            flows: HashMap::new(),
        }
    }

    pub(super) fn ingest(&mut self, packet: Vec<u8>) {
        let Some(ip) = IpPacket::parse(&packet) else {
            return;
        };
        if ip.protocol != IpProtocol::Tcp {
            return;
        }
        let Ok(tcp) = TcpPacket::new_checked(&packet[ip.payload]) else {
            return;
        };
        if tcp.src_port() == 0 || tcp.dst_port() == 0 {
            return;
        }
        let key = FlowKey {
            source: SocketAddr::new(ip.source, tcp.src_port()),
            destination: SocketAddr::new(ip.destination, tcp.dst_port()),
        };
        let mut new_flow = None;
        if !self.flows.contains_key(&key) && tcp.syn() && !tcp.ack() && !tcp.rst() {
            if self.flows.len() >= MAX_FLOWS {
                return;
            }
            let mut socket = Socket::new(
                SocketBuffer::new(vec![0; SOCKET_BUFFER]),
                SocketBuffer::new(vec![0; SOCKET_BUFFER]),
            );
            socket.set_timeout(Some(Duration::from_secs(180)));
            if socket.listen(key.destination).is_err() {
                return;
            }
            let socket = self.sockets.add(socket);
            let (client, bridge) = duplex(SOCKET_BUFFER);
            new_flow = Some(Flow {
                socket,
                bridge,
                client: Some(client),
                relay: None,
                client_finished: false,
            });
        }
        self.device.rx_queue.push_back(packet);
        self.iface
            .poll(Instant::now(), &mut self.device, &mut self.sockets);
        if let Some(flow) = new_flow {
            if self.sockets.get::<Socket>(flow.socket).state() == State::SynReceived {
                self.flows.insert(key, flow);
            } else {
                self.sockets.remove(flow.socket);
            }
        }
    }

    pub(super) fn drive(
        &mut self,
        cx: &mut Context<'_>,
        mut connected: impl FnMut(SocketAddr, DuplexStream) -> AbortHandle,
        mut transmit: impl FnMut(Vec<u8>),
    ) {
        self.iface
            .poll(Instant::now(), &mut self.device, &mut self.sockets);
        let mut send_buf = [0; 8192];
        self.flows.retain(|key, flow| {
            let socket = self.sockets.get_mut::<Socket>(flow.socket);
            if matches!(socket.state(), State::Established | State::CloseWait)
                && let Some(client) = flow.client.take()
            {
                flow.relay = Some(connected(key.destination, client));
            }
            if flow.relay.is_some() {
                flow.transfer(cx, socket, &mut send_buf);
            }
            if socket.state() == State::Closed {
                self.sockets.remove(flow.socket);
                return false;
            }
            true
        });
        self.iface
            .poll(Instant::now(), &mut self.device, &mut self.sockets);
        for packet in self.device.tx_queue.drain(..) {
            transmit(packet);
        }
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(super) fn poll_delay(&mut self) -> Option<std::time::Duration> {
        self.iface
            .poll_delay(Instant::now(), &self.sockets)
            .map(Into::into)
    }
}

impl Flow {
    fn transfer(&mut self, cx: &mut Context<'_>, socket: &mut Socket<'_>, send_buf: &mut [u8]) {
        while socket.can_recv() {
            let Ok(bytes) = socket.peek(socket.recv_queue()) else {
                return;
            };
            match Pin::new(&mut self.bridge).poll_write(cx, bytes) {
                Poll::Ready(Ok(n)) if n != 0 => {
                    let _ = socket.recv(|_| (n, ()));
                }
                Poll::Pending => break,
                _ => {
                    socket.abort();
                    return;
                }
            }
        }
        let peer_finished = !socket.may_recv() && socket.recv_queue() == 0;
        if peer_finished && !self.client_finished {
            let _ = Pin::new(&mut self.bridge).poll_shutdown(cx);
            self.client_finished = true;
        }

        while socket.can_send() {
            let capacity = (socket.send_capacity() - socket.send_queue()).min(send_buf.len());
            let mut output = ReadBuf::new(&mut send_buf[..capacity]);
            match Pin::new(&mut self.bridge).poll_read(cx, &mut output) {
                Poll::Ready(Ok(())) if output.filled().is_empty() => {
                    socket.close();
                    break;
                }
                Poll::Ready(Ok(())) => {
                    let _ = socket.send_slice(output.filled());
                }
                Poll::Pending => break,
                Poll::Ready(Err(_)) => {
                    socket.abort();
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::net::{IpAddr, SocketAddrV4};

    use crate::tun::TUN_IPV6;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{sleep, timeout};

    use super::*;

    #[tokio::test]
    async fn relays_ipv4_tcp_with_backpressure_and_half_close() {
        let addr = Ipv4Addr::new(198, 18, 0, 1);
        let host = Ipv4Addr::new(198, 18, 0, 2);
        let destination = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 443);
        assert_relay(addr, host.into(), destination.into()).await;
    }

    #[tokio::test]
    async fn relays_ipv6_tcp_with_backpressure_and_half_close() {
        assert_relay(
            Ipv4Addr::new(198, 18, 0, 1),
            "fd00:a7e0:726f::2".parse().unwrap(),
            "[2001:db8::10]:443".parse().unwrap(),
        )
        .await;
    }

    async fn assert_relay(addr: Ipv4Addr, host: IpAddr, destination: SocketAddr) {
        let mut layer = TcpLayer::new(addr, Some(TUN_IPV6), 1500);
        let mut device = IpDevice::new(1500);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(match host {
                    IpAddr::V4(host) => Ipv4Cidr::new(host, 32).into(),
                    IpAddr::V6(host) => Ipv6Cidr::new(host, 128).into(),
                })
                .unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(addr).unwrap();
        iface.routes_mut().add_default_ipv6_route(TUN_IPV6).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let mut client = Socket::new(
            SocketBuffer::new(vec![0; 4096]),
            SocketBuffer::new(vec![0; 4096]),
        );
        client
            .connect(iface.context(), destination, (host, 49152))
            .unwrap();
        let handle = sockets.add(client);

        let payload = (0..65_537).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let expected = payload.iter().rev().copied().collect::<Vec<_>>();
        let mut received = Vec::new();
        let mut sent = 0;
        let mut half_closed = false;
        let mut attempts = 0;
        timeout(std::time::Duration::from_secs(8), async {
            loop {
                iface.poll(Instant::now(), &mut device, &mut sockets);
                while let Some(pkt) = device.tx_queue.pop_front() {
                    layer.ingest(pkt);
                }
                poll_fn(|cx| {
                    layer.drive(
                        cx,
                        |request, mut bridge| {
                            assert_eq!(request, destination);
                            attempts += 1;
                            tokio::spawn(async move {
                                let mut bytes = Vec::new();
                                bridge.read_to_end(&mut bytes).await.unwrap();
                                bytes.reverse();
                                bridge.write_all(&bytes).await.unwrap();
                                bridge.shutdown().await.unwrap();
                            })
                            .abort_handle()
                        },
                        |pkt| device.rx_queue.push_back(pkt),
                    );
                    Poll::Ready(())
                })
                .await;
                let socket = sockets.get_mut::<Socket>(handle);
                if socket.can_send() && sent < payload.len() {
                    sent += socket.send_slice(&payload[sent..]).unwrap();
                }
                if sent == payload.len() && !half_closed {
                    socket.close();
                    half_closed = true;
                }
                if socket.can_recv() {
                    socket
                        .recv(|part| {
                            received.extend_from_slice(part);
                            (part.len(), ())
                        })
                        .unwrap();
                }
                if received.len() >= expected.len() {
                    break;
                }
                sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("TCP flow did not finish");
        assert_eq!(attempts, 1);
        assert_eq!(received, expected);
    }
}
