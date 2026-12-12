"""Run against a local sing-box with V2Ray gRPC support. No internet access needed."""
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager

UUID = "d755e775-c384-4bd8-bc81-6b0d8f4ef672"


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def run(cmd, listen):
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL)
    try:
        for _ in range(150):
            if proc.poll() is not None:
                raise RuntimeError(f"{cmd[0]} exited {proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", listen), .1):
                    break
            except OSError:
                time.sleep(.04)
        else:
            raise TimeoutError(cmd[0])
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def exercise(folder, tls):
    inbound = {"type": "vless", "listen": "127.0.0.1", "listen_port": port(),
               "users": [{"uuid": UUID}], "transport": {"type": "grpc", "service_name": "echo"}}
    if tls:
        inbound["tls"] = dict(enabled=True, alpn=["h2"], certificate_path=str(folder/"cert.pem"),
                              key_path=str(folder/"key.pem"))
    server = folder/"server.json"
    server.write_text(json.dumps({"log": {"level": "error"}, "inbounds": [inbound],
                                  "outbounds": [{"type": "direct"}]}))
    local = port()
    client = folder/"config.yaml"
    client.write_text(f"""mixed-port: {local}
proxies:
  - name: test
    type: vless
    server: 127.0.0.1
    port: {inbound['listen_port']}
    uuid: {UUID}
    network: grpc
    grpc-opts: {{grpc-service-name: echo}}
    tls: {str(tls).lower()}
    servername: localhost
    skip-cert-verify: true
    alpn: [h2]
rules: ['MATCH,test']
""")
    with socket.socket() as target, run([sys.argv[2], "run", "-c", str(server)], inbound["listen_port"]), run([sys.argv[1], str(client)], local):
        target.bind(("127.0.0.1", 0))
        target.listen()
        target.settimeout(5)
        with socket.create_connection(("127.0.0.1", local), 5) as peer:
            addr = "127.0.0.1:%s" % target.getsockname()[1]
            peer.sendall(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
            with peer.makefile("rb") as stream:
                status = stream.readline()
                assert b"200" in status, status
                while stream.readline() not in (b"\r\n", b""):
                    pass
                peer.sendall(b"ping")
                with closing(target.accept()[0]) as echo:
                    echo.settimeout(5)
                    assert echo.makefile("rb").read(4) == b"ping"
                    echo.sendall(b"pong")
                    assert stream.read(4) == b"pong"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        openssl = shutil.which("openssl")
        if not openssl:
            sys.exit("OpenSSL is required for the disposable loopback certificate")
        subprocess.run([openssl,"req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=localhost","-keyout","key.pem","-out","cert.pem"],
                       check=True, cwd=tmp, stderr=subprocess.DEVNULL)
        failures = []
        for tls in (False, True):
            try:
                exercise(Path(tmp), tls)
                print("PASS VLESS gRPC TLS=%s bidirectional" % tls)
            except Exception as error:
                failures.append(tls)
                print("FAIL VLESS gRPC TLS=%s" % tls, repr(error))
        sys.exit(bool(failures))
