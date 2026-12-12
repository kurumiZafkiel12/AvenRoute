"""Exercise the Linux TUN binary with real IPv4 sockets in CI namespaces."""

import contextlib
import ipaddress
import os
from pathlib import Path
import selectors
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

PEER = "192.0.2.2"
UPLINK = "192.0.2.1"
DNS = "192.0.2.53"  # Deliberately absent from the peer namespace.
ANSWER = socket.inet_aton(PEER)
PAYLOAD = bytes(range(256)) * 256


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        assert part, "unexpected EOF"
        data.extend(part)
    return bytes(data)


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        assert self.client_address[0] == UPLINK, "TCP bypassed the core uplink"
        self.request.settimeout(8)
        assert receive(self.request, len(PAYLOAD)) == PAYLOAD
        assert self.request.recv(1) == b"", "client FIN was not relayed"
        self.request.sendall(PAYLOAD)


class UdpEcho(socketserver.BaseRequestHandler):
    # The upstream observes a stable core UDP source port across requests.
    sender = None

    def handle(self):
        data, sock = self.request
        if self.sender is None and data == b"one":
            assert self.client_address[0] == UPLINK, "UDP bypassed the core uplink"
            type(self).sender = self.client_address
        assert self.client_address == self.sender, "UDP flow changed upstream endpoint"
        sock.sendto(data, self.client_address)
        sock.sendto(data + b"!", self.client_address)


class DnsFixture(socketserver.BaseRequestHandler):
    def handle(self):
        assert self.client_address[0] == UPLINK, "DNS bypassed the core uplink"
        data, sock = self.request
        kind, qclass = struct.unpack("!HH", data[-4:])
        assert qclass == 1 and kind in (1, 28), data
        record = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + ANSWER if kind == 1 else b""
        header = data[:2] + struct.pack("!5H", 0x8180, 1, bool(record), 0, 0)
        sock.sendto(header + data[12:] + record, self.client_address)


def serve_peer():
    with socketserver.TCPServer((PEER, 0), TcpEcho) as tcp, \
         socketserver.UDPServer((PEER, 0), UdpEcho) as udp, \
         socketserver.UDPServer((PEER, 0), DnsFixture) as dns:
        for server in (tcp, udp, dns):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        print(*(server.server_address[1] for server in (tcp, udp, dns)), flush=True)
        threading.Event().wait()


@contextlib.contextmanager
def child(args):
    with subprocess.Popen(args, stdout=subprocess.PIPE) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def wait_for_line(proc, prefix):
    deadline = time.monotonic() + 15
    seen = b""
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while selector.select(max(0, deadline - time.monotonic())):
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                break
            seen += chunk
            lines = seen.split(b"\n")
            for line in lines[:-1]:
                if line.startswith(prefix):
                    return line.decode()
    raise AssertionError(f"missing {prefix!r}; status={proc.poll()}, stdout={seen!r}")


def exercise(executable, uid, gid, namespace):
    drop = ["setpriv", "--reuid", uid, "--regid", gid, "--clear-groups",
            "--bounding-set=-all", "--no-new-privs"]
    with child(["ip", "netns", "exec", namespace, sys.executable, __file__, "peer"]) as peer:
        tcp_port, udp_port, dns_port = map(int, wait_for_line(peer, b"").split())
        config = f"""mixed-port: 0
rules: ['DOMAIN,fake.test,DIRECT', 'IP-CIDR,{PEER}/32,DIRECT,no-resolve', 'MATCH,REJECT']
tun:
  enable: true
  device: aventest
  auto-route: false
  dns-hijack: ['any:53', 'tcp://any:53']
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.2.0/24
  fake-ip-filter: ['*.real.test']
  system-resolver-fallback: false
  nameserver: ['{PEER}:{dns_port}']
"""
        with tempfile.TemporaryDirectory() as tmp:
            # setpriv must be able to read the config after dropping privileges.
            os.chmod(tmp, 0o755)
            path = Path(tmp, "config.yaml")
            path.write_text(config.replace("device: aventest", "device: absenttun"))
            args = [*drop, executable, "-f", str(path)]
            failed = subprocess.run(args, timeout=10, capture_output=True)
            assert failed.returncode != 0 and b"absenttun" in failed.stderr, failed
            assert b"\nTUN " not in failed.stdout, failed
            path.write_text(config.replace("  auto-route: false", "  mtu: 1500\n  auto-route: false"))
            failed = subprocess.run(args, timeout=10, capture_output=True)
            assert failed.returncode != 0 and b"MTU is 1400" in failed.stderr, failed
            assert b"\nTUN " not in failed.stdout, failed
            path.write_text(config)
            with child(args) as core:
                assert wait_for_line(core, b"TUN ").split()[1] == "aventest"
                check_tcp(PEER, tcp_port)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(8)
                    udp.connect((PEER, udp_port))
                    for data in (b"one", b"two"):
                        udp.send(data)
                        assert {udp.recv(4096), udp.recv(4096)} == {data, data + b"!"}
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(8)
                    udp.connect((DNS, 53))
                    udp.send(query(1, "host.real.test"))
                    assert answer(udp.recv(4096), 1) == ANSWER
                    udp.send(query(2, "fake.test"))
                    fake = answer(udp.recv(4096), 2)
                    assert ipaddress.IPv4Address(fake) in ipaddress.ip_network("198.18.2.0/24")
                with socket.create_connection((DNS, 53), timeout=8) as tcp:
                    for ident, name, expected in ((3, "host.real.test", ANSWER), (4, "fake.test", fake)):
                        packet = query(ident, name)
                        tcp.sendall(struct.pack("!H", len(packet)) + packet)
                        (length,) = struct.unpack("!H", receive(tcp, 2))
                        assert answer(receive(tcp, length), ident) == expected
                check_tcp(socket.inet_ntoa(fake), tcp_port)
    print("Linux TUN TCP, direct UDP and UDP/TCP DNS passed")


def check_tcp(address, port):
    with socket.create_connection((address, port), timeout=8) as tcp:
        tcp.sendall(PAYLOAD)
        tcp.shutdown(socket.SHUT_WR)
        assert receive(tcp, len(PAYLOAD)) == PAYLOAD
        assert tcp.recv(1) == b""


def query(ident, name):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def answer(reply, ident):
    rid, flags, questions, answers, _, _ = struct.unpack_from("!6H", reply)
    assert (rid, flags & 0x800F, questions, answers) == (ident, 0x8000, 1, 1), reply
    return reply[-4:]


if __name__ == "__main__":
    if sys.argv[1:] == ["peer"]:
        serve_peer()
    else:
        exercise(*sys.argv[1:])
