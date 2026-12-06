"""Exercise both inbound protocols against a local TCP server."""

import contextlib
import ipaddress
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        data = self.request.makefile("rb").read()
        self.request.sendall(data)


def receive(client, size):
    data = bytearray()
    while len(data) < size:
        chunk = client.recv(size - len(data))
        if not chunk:
            raise EOFError(f"expected {size} bytes, got {data!r}")
        data.extend(chunk)
    return bytes(data)


def socks_request(proxy, port, host, expected, payload=b"", command=1):
    with socket.create_connection(proxy, timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert receive(client, 2) == b"\x05\x00"
        try:
            address = ipaddress.ip_address(host)
            target = bytes([1 if address.version == 4 else 4]) + address.packed
        except ValueError:
            name = host.encode("ascii")
            target = bytes([3, len(name)]) + name
        client.sendall(bytes([5, command, 0]) + target + port.to_bytes(2, "big") + payload)
        version, code, reserved, kind = receive(client, 4)
        assert (version, code, reserved) == (5, expected, 0), (host, code)
        receive(client, {1: 6, 4: 18}[kind])
        if payload:
            client.shutdown(socket.SHUT_WR)
            assert receive(client, len(payload)) == payload
            assert client.recv(1) == b""


def http_request(proxy, request, expected, payload=b""):
    with socket.create_connection(proxy, timeout=5) as client:
        client.sendall(request + payload)
        with client.makefile("rb") as response:
            status = response.readline()
            assert status.startswith(f"HTTP/1.1 {expected} ".encode()), status
            while True:
                header = response.readline()
                if header == b"\r\n":
                    break
                assert header, "incomplete proxy response"
            if payload:
                client.shutdown(socket.SHUT_WR)
                assert response.read() == payload


def connect(host, port):
    authority = f"{host}:{port}"
    return f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()


def smoke(executable):
    config = '''
socks5 = "127.0.0.1:0"
http_connect = "127.0.0.1:0"
default_action = "reject"

[[rules]]
match = "domain"
value = "localhost"
action = "direct"

[[rules]]
match = "domain"
value = "exact.invalid"
action = "reject"

[[rules]]
match = "domain_suffix"
value = "example.invalid"
action = "reject"

[[rules]]
match = "ip_cidr"
value = "127.0.0.1/32"
action = "direct"

[[rules]]
match = "ip_cidr"
value = "::1/128"
action = "direct"

[[rules]]
match = "ip_cidr"
value = "127.0.0.0/8"
action = "reject"
'''
    class IPv6EchoServer(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6

    with contextlib.ExitStack() as stack:
        echo4 = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo))
        echo6 = stack.enter_context(IPv6EchoServer(("::1", 0), Echo))
        for server in (echo4, echo6):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        path = Path(directory) / "smoke.toml"
        path.write_text(config, encoding="utf-8")
        process = subprocess.Popen([executable, str(path)], stdout=subprocess.PIPE, text=True)
        try:
            assert process.stdout.readline().startswith("AvenRoute ")
            socks = ("127.0.0.1", int(process.stdout.readline().rsplit(":", 1)[1]))
            http = ("127.0.0.1", int(process.stdout.readline().rsplit(":", 1)[1]))
            port4 = echo4.server_address[1]
            port6 = echo6.server_address[1]
            socks_request(socks, port4, "LOCALHOST", 0, b"SOCKS hostname and half-close")
            socks_request(socks, port4, "127.0.0.1", 0, b"SOCKS IPv4")
            socks_request(socks, port6, "::1", 0, b"SOCKS IPv6")
            socks_request(socks, port4, "192.0.2.1", 2)
            socks_request(socks, port4, "a.example.invalid.", 2)
            socks_request(socks, port4, "127.0.0.1", 7, command=3)
            http_request(http, connect("127.0.0.1", port4), 200, b"CONNECT pipelined payload")
            http_request(http, connect("[::1]", port6), 200, b"CONNECT IPv6")
            http_request(http, connect("localhost", port4), 200, b"CONNECT hostname")
            http_request(http, connect("192.0.2.1", port4), 403)
            http_request(http, connect("example.invalid", port4), 403)
            http_request(http, connect("EXACT.INVALID.", port4), 403)
            with socket.create_connection(socks, timeout=5) as client:
                client.sendall(b"\x05\x01\x02")
                assert receive(client, 2) == b"\x05\xff"
            http_request(http, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 405)
            http_request(http, b"CONNECT example.com HTTP/1.1\r\n\r\n", 400)
            http_request(http, b"CONNECT example.com:443 HTTP/1.1\r\nX-Long: " + b"x" * 8192 + b"\r\n\r\n", 431)
            print("PASS: 16 SOCKS5, HTTP CONNECT, and routing checks")
        finally:
            process.terminate()
            process.wait(timeout=5)
            process.stdout.close()


if __name__ == "__main__":
    smoke(str(Path(sys.argv[1]).resolve()))
