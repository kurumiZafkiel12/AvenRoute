"""Exercise the cross-compiled executable, using only loopback TCP."""
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp, socket.socket() as target:
    target.bind(('127.0.0.1',0))
    target.listen()
    target.settimeout(5)
    port=target.getsockname()[1]
    cfg=Path(tmp)/'config.yaml'
    cfg.write_text("mixed-port: 18983\nrules: ['IP-CIDR,127.0.0.0/8,DIRECT','MATCH,REJECT']\n")
    with subprocess.Popen([*sys.argv[1:],'-f',cfg]) as proc:
        try:
            for _ in range(100):
                try:
                    client=socket.create_connection(('127.0.0.1',18983),3)
                    break
                except ConnectionRefusedError:
                    time.sleep(.05)
            else:
                raise RuntimeError('startup failed')
            with client:
                client.sendall(f'CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n'.encode())
                assert b'200' in client.recv(256)
                with target.accept()[0] as server:
                    client.sendall(b'hello')
                    assert server.recv(5,socket.MSG_WAITALL)==b'hello'
                    server.sendall(b'world')
                    assert client.recv(5,socket.MSG_WAITALL)==b'world'
            print("PASS MIPS CONNECT relay")
        finally:
            proc.terminate()
