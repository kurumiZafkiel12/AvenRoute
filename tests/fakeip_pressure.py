"""Exercise real UDP responses, capacity and expiry. Takes at least one DNS TTL."""
from contextlib import contextmanager
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time


@contextmanager
def resolver(prefix):
    with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as sock:
        path = Path(folder) / "dns.yaml"
        path.write_text("mixed-port: 0\ndns:\n  enable: true\n  listen: 127.0.0.1:0\n"
                        f"  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.0/{prefix}\n")
        proc = subprocess.Popen([sys.argv[1], path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            line = next(line for line in proc.stdout if line.startswith(b"DNS "))
            sock.connect(("127.0.0.1", int(line.rsplit(b":", 1)[1])))
            sock.settimeout(3)

            def query(index, expected=0):
                label = str(index).encode()
                packet = struct.pack("!6H", index % 65536, 256, 1, 0, 0, 0)
                sock.send(packet + bytes([len(label)]) + label + b"\x04test\0\0\1\0\1")
                answer = sock.recv(512)
                code = answer[3] & 15
                assert answer[:2] == packet[:2] and code == expected, (index, code, prefix)
                if not code:
                    assert struct.unpack("!IH", answer[-10:-4]) == (60, 4)
                    return answer[-4:]

            yield query
        finally:
            proc.terminate()
            _, errors = proc.communicate(timeout=5)
        assert errors.count(b"all leases active") == int(prefix == 16), errors


with resolver(16) as small:
    addresses = [small(i) for i in range(65533)]
    assert len(set(addresses)) == 65533
    assert small(0) == addresses[0]
    for i in range(65533, 65536):
        small(i, expected=2)
    deadline = time.monotonic() + 61
    print("PASS /16 65533 unique, 3 SERVFAIL, active leases retained")
    with resolver(15) as large:
        assert len({large(i) for i in range(70000)}) == 70000
        print("PASS /15 70000 unique")
    time.sleep(max(0, deadline - time.monotonic()))
    assert small(65536) == addresses[1] and small(0) == addresses[0]
    print("PASS /16 recovered after TTL, oldest idle lease reused, hot lease retained")
