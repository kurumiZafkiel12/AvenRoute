"""End-to-end smoke tests for AvenRoute (legacy TOML + Mihomo YAML + Clash API + UDP)."""

import contextlib
import ipaddress
import json
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        data = self.request.makefile("rb").read()
        self.request.sendall(data)


class PlainHttpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        req = self.request.recv(4096)
        first_line = req.split(b"\r\n", 1)[0].decode("ascii", "replace")
        body = f"OK:{first_line}".encode()
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            + f"Content-Length: {len(body)}\r\n".encode()
            + b"Connection: close\r\n\r\n"
            + body
        )
        self.request.sendall(resp)


class UdpEchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(b"UDP-ECHO:" + data, self.client_address)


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


def socks_udp_roundtrip(proxy, udp_dest_port, payload):
    with socket.create_connection(proxy, timeout=5) as ctrl:
        ctrl.sendall(b"\x05\x01\x00")
        assert receive(ctrl, 2) == b"\x05\x00"
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        ver, code, rsv, atyp = receive(ctrl, 4)
        assert (ver, code, rsv, atyp) == (5, 0, 0, 1)
        relay_ip = socket.inet_ntoa(receive(ctrl, 4))
        relay_port = int.from_bytes(receive(ctrl, 2), "big")

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            pkt = (
                b"\x00\x00\x00\x01"
                + socket.inet_aton("127.0.0.1")
                + udp_dest_port.to_bytes(2, "big")
                + payload
            )
            udp.sendto(pkt, (relay_ip, relay_port))
            reply, _ = udp.recvfrom(4096)
            assert reply[:4] == b"\x00\x00\x00\x01"
            return reply[10:]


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


def http_plain_get(proxy, host, port, path):
    req = f"GET http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode()
    with socket.create_connection(proxy, timeout=5) as client:
        client.sendall(req)
        data = b""
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            data += chunk
        return data


def connect(host, port):
    authority = f"{host}:{port}"
    return f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()


def api_call(base_url, path, method="GET", token=None, body=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw_body = None
    if body is not None:
        raw_body = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url + path, data=raw_body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        raw = resp.read()
        return resp.status, (json.loads(raw.decode()) if raw else None)


def smoke_legacy_toml(executable):
    config = """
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
"""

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
            socks_request(socks, port4, "127.0.0.1", 7, command=2)  # BIND unsupported
            http_request(http, connect("127.0.0.1", port4), 200, b"CONNECT pipelined payload")
            http_request(http, connect("[::1]", port6), 200, b"CONNECT IPv6")
            http_request(http, connect("localhost", port4), 200, b"CONNECT hostname")
            http_request(http, connect("192.0.2.1", port4), 403)
            http_request(http, connect("example.invalid", port4), 403)
            http_request(http, connect("EXACT.INVALID.", port4), 403)
            with socket.create_connection(socks, timeout=5) as client:
                client.sendall(b"\x05\x01\x02")
                assert receive(client, 2) == b"\x05\xff"
            http_request(http, b"GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\n\r\n", 403)
            http_request(http, b"CONNECT example.com HTTP/1.1\r\n\r\n", 400)
            http_request(http, b"CONNECT example.com:443 HTTP/1.1\r\nX-Long: " + b"x" * 16384 + b"\r\n\r\n", 431)
            print("PASS [legacy TOML]: 16 checks")
        finally:
            process.terminate()
            process.wait(timeout=5)
            process.stdout.close()


def smoke_mihomo_yaml(executable, expected_version):
    with contextlib.ExitStack() as stack:
        echo_tcp = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo))
        plain_http = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), PlainHttpHandler))
        echo_udp = stack.enter_context(socketserver.ThreadingUDPServer(("127.0.0.1", 0), UdpEchoHandler))
        for server in (echo_tcp, plain_http, echo_udp):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)

        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))

        # 1. Start an upstream AvenRoute instance acting as a SOCKS5 upstream node
        upstream_yaml = directory / "upstream.yaml"
        upstream_yaml.write_text(
            "socks-port: 0\nmode: direct\n",
            encoding="utf-8",
        )
        upstream_proc = subprocess.Popen(
            [executable, "-f", str(upstream_yaml)],
            stdout=subprocess.PIPE,
            text=True,
        )
        stack.callback(lambda: (upstream_proc.terminate(), upstream_proc.wait(timeout=5), upstream_proc.stdout.close()))
        assert upstream_proc.stdout.readline().startswith("AvenRoute ")
        upstream_socks_port = int(upstream_proc.stdout.readline().rsplit(":", 1)[1])

        # 2. Write a local rule-provider file
        rules_file = directory / "blocked.yaml"
        rules_file.write_text("payload:\n  - '+.blocked-provider.invalid'\n", encoding="utf-8")

        # 3. Start main AvenRoute with Mihomo YAML (mixed-port, proxy-groups, rule-providers, Clash API)
        main_yaml = directory / "mihomo.yaml"
        main_yaml.write_text(
            f"""
mixed-port: 0
allow-lan: false
mode: rule
external-controller: 127.0.0.1:0
secret: top-secret-token
unknown-mihomo-option: true

proxies:
  - name: UpstreamSocks
    type: socks5
    server: 127.0.0.1
    port: {upstream_socks_port}

proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - UpstreamSocks
      - REJECT
      - DIRECT

rule-providers:
  blocked:
    type: file
    behavior: domain
    path: blocked.yaml

rules:
  - RULE-SET,blocked,REJECT
  - DOMAIN-KEYWORD,forbidden,REJECT
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
  - MATCH,Proxy
""",
            encoding="utf-8",
        )

        proc = subprocess.Popen(
            [executable, "-f", str(main_yaml)],
            stdout=subprocess.PIPE,
            text=True,
        )
        stack.callback(lambda: (proc.terminate(), proc.wait(timeout=5), proc.stdout.close()))

        assert proc.stdout.readline().strip() == f"AvenRoute {expected_version}"
        mixed_line = proc.stdout.readline().strip()
        api_line = proc.stdout.readline().strip()
        assert mixed_line.startswith("MIXED "), mixed_line
        assert api_line.startswith("API "), api_line
        mixed = ("127.0.0.1", int(mixed_line.rsplit(":", 1)[1]))
        api_url = api_line.split(" ", 1)[1]

        tcp_port = echo_tcp.server_address[1]
        http_port = plain_http.server_address[1]
        udp_port = echo_udp.server_address[1]

        # Mixed-port SOCKS5 -> routed through Proxy -> UpstreamSocks -> echo_tcp
        socks_request(mixed, tcp_port, "127.0.0.1", 0, b"via-upstream-socks5")
        # Mixed-port HTTP CONNECT -> routed through Proxy -> UpstreamSocks -> echo_tcp
        http_request(mixed, connect("127.0.0.1", tcp_port), 200, b"via-mixed-http-connect")
        # Mixed-port plain HTTP GET proxy
        plain_resp = http_plain_get(mixed, "127.0.0.1", http_port, "/hello?a=1")
        assert b"OK:GET /hello?a=1 HTTP/1.1" in plain_resp, plain_resp
        # Mixed-port SOCKS5 UDP ASSOCIATE
        udp_reply = socks_udp_roundtrip(mixed, udp_port, b"ping-udp")
        assert udp_reply == b"UDP-ECHO:ping-udp", udp_reply

        # Rule checks (rule-provider, keyword, ip-cidr no-resolve)
        socks_request(mixed, tcp_port, "sub.blocked-provider.invalid", 2)
        socks_request(mixed, tcp_port, "my-forbidden-site.test", 2)
        socks_request(mixed, tcp_port, "192.0.2.99", 2)

        # Clash API auth check (401 without token)
        try:
            api_call(api_url, "/version")
            raise AssertionError("expected 401 without secret")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401

        # Clash API /version, /configs, /proxies, /rules, /connections
        st, ver = api_call(api_url, "/version", token="top-secret-token")
        assert st == 200 and ver["version"] == expected_version and ver["meta"] is True

        st, proxies = api_call(api_url, "/proxies", token="top-secret-token")
        assert st == 200 and proxies["proxies"]["Proxy"]["now"] == "UpstreamSocks"

        st, rules = api_call(api_url, "/rules", token="top-secret-token")
        assert st == 200 and len(rules["rules"]) == 4

        # Switch Proxy group to REJECT via PUT /proxies/Proxy -> connection should now be rejected
        st, _ = api_call(api_url, "/proxies/Proxy", method="PUT", token="top-secret-token", body={"name": "REJECT"})
        assert st == 204
        socks_request(mixed, tcp_port, "127.0.0.1", 2)

        # Switch mode to direct via PATCH /configs -> connection should bypass rules and succeed
        st, _ = api_call(api_url, "/configs", method="PATCH", token="top-secret-token", body={"mode": "direct"})
        assert st == 204
        socks_request(mixed, tcp_port, "127.0.0.1", 0, b"direct-mode-ok")

        st, conns = api_call(api_url, "/connections", token="top-secret-token")
        assert st == 200 and conns["uploadTotal"] > 0 and conns["downloadTotal"] > 0

        print("PASS [Mihomo YAML + Mixed + UDP + Upstream + Clash API]: all checks passed")


def smoke_dns(executable):
    import struct

    def query(name, kind=1):
        return (b"\xab\xcd\x01\x00\x00\x01" + bytes(6)
                + b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
                + b"\x00" + struct.pack("!HH", kind, 1))

    class LocalDns(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            is_a = data[-4:-2] == b"\x00\x01"
            is_mx = data[-4:-2] == b"\x00\x0f"
            answer = (b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01" if is_a
                      else b"\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x04\x00\x0a\xc0\x0c" if is_mx
                      else b"")
            sock.sendto(data[:2] + b"\x81\x80\x00\x01" + struct.pack("!H", bool(answer))
                        + bytes(4) + data[12:] + answer, self.client_address)

    with contextlib.ExitStack() as stack:
        ns = stack.enter_context(socketserver.UDPServer(("127.0.0.1", 0), LocalDns))
        echo = stack.enter_context(socketserver.TCPServer(("127.0.0.1", 0), Echo))
        for server in (ns, echo):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cfg = directory / "dns.yaml"
        source = f"""mixed-port: 0
external-controller: 127.0.0.1:0
dns:
  enable: true
  listen: 127.0.0.1:0
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.2.0/24
  fake-ip-filter: ['*.local.test']
  system-resolver-fallback: false
  nameserver: ['127.0.0.1:{ns.server_address[1]}']
rules: ['DOMAIN,through.test,DIRECT', 'MATCH,REJECT']
"""
        cfg.write_text(source)

        proc = subprocess.Popen([executable, "-f", str(cfg)], stdout=subprocess.PIPE, text=True)
        stdout = proc.stdout
        assert stdout is not None
        stack.callback(lambda: (proc.terminate(), proc.wait(timeout=5), stdout.close()))
        lines = [stdout.readline().strip() for _ in range(3)]
        assert lines[2].startswith("DNS "), lines
        lines.append(stdout.readline().strip())
        ports = dict(line.split(" ", 1) for line in lines)
        dns = ("127.0.0.1", int(ports["DNS"].rsplit(":", 1)[1]))
        mixed = ("127.0.0.1", int(ports["MIXED"].rsplit(":", 1)[1]))
        api_url = ports["API"]

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            client.connect(dns)

            def udp(name, kind=1):
                packet = query(name, kind)
                client.send(packet)
                reply = client.recv(4096)
                assert reply[:2] == packet[:2] and reply[3] & 15 == 0, reply
                return reply

            reply = udp("through.test")
            assert reply[6:8] == b"\x00\x01"
            fake = ipaddress.IPv4Address(reply[-4:])
            assert fake in ipaddress.ip_network("198.18.2.0/24")
            assert udp("ThRoUgH.Test")[-4:] == fake.packed
            assert udp("through.test", 28)[6:8] == bytes(2)
            assert udp("host.local.test")[-4:] == socket.inet_aton("127.0.0.1")
            assert udp("host.local.test", 15)[-4:] == b"\x00\x0a\xc0\x0c"

        with socket.create_connection(dns, timeout=4) as client:
            packet = query("through.test")
            client.sendall(struct.pack("!H", len(packet)) + packet)
            assert receive(client, struct.unpack("!H", receive(client, 2))[0])[-4:] == fake.packed

        socks_request(mixed, echo.server_address[1], str(fake), 0, b"fake-ip-through-router")
        st, _ = api_call(api_url, "/configs", method="PUT", body={"path": str(cfg)})
        assert st == 204
        socks_request(mixed, echo.server_address[1], str(fake), 0, b"fake-ip-after-reload")
        cfg.write_text(source.replace("listen: 127.0.0.1:0", "listen: 127.0.0.1:53"))
        try:
            api_call(api_url, "/configs", method="PUT", body={"path": str(cfg)})
            raise AssertionError("reload unexpectedly changed the bound DNS listener")
        except urllib.error.HTTPError as exc:
            assert exc.code == 400
        print("PASS [DNS]: UDP/TCP, forwarding, Fake-IP routing and reload")


if __name__ == "__main__":
    exe = str(Path(sys.argv[1]).resolve())
    smoke_legacy_toml(exe)
    product, expected_version = subprocess.check_output([exe, "--version"], text=True).strip().split()
    assert product == "AvenRoute"
    smoke_mihomo_yaml(exe, expected_version)
    smoke_dns(exe)
