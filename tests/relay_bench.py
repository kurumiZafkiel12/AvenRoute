"""Loopback downstream transfer via the real HTTP CONNECT listener."""
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

def transfer(address, mib):
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(5)
        with socket.create_connection(address, timeout=10) as client:
            addr = f"127.0.0.1:{server.getsockname()[1]}"
            client.sendall(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
            h = b""
            while not h.endswith(b"\r\n\r\n"):
                part = client.recv(1024)
                assert part
                h += part
            assert b"200" in h
            with server.accept()[0] as sender:
                chunk = bytes(1 << 20)
                def pump():
                    for _ in range(mib):
                        sender.sendall(chunk)
                    sender.shutdown(socket.SHUT_WR)
                start = time.perf_counter()
                worker = threading.Thread(target=pump)
                worker.start()
                buf = bytearray(len(chunk))
                count = 0
                while n := client.recv_into(buf):
                    count += n
                worker.join()
                duration = time.perf_counter() - start
                assert count == mib * len(chunk)
                print(f"{mib} MiB {mib/duration:.1f} MiB/s")
                return mib / duration

with tempfile.TemporaryDirectory() as d:
    cfg = Path(d)/"relay.yaml"
    cfg.write_text("mixed-port: 0\nrules: ['MATCH,DIRECT']\n")
    p = subprocess.Popen([sys.argv[1], str(cfg)], stdout=subprocess.PIPE, text=True)
    try:
        line = next(x for x in p.stdout if x.startswith("MIXED "))
        address = ("127.0.0.1", int(line.rsplit(":",1)[1]))
        transfer(address,16)
        print("median MiB/s", round(statistics.median(transfer(address,256) for _ in range(5)),1))
    finally:
        p.terminate()
        p.wait(timeout=5)
