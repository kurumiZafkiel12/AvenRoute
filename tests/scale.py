"""Windows release RSS and 100 real CONNECT misses per rule count."""
import ctypes as ct
from pathlib import Path
import socket, subprocess, sys, tempfile, time

def rss(proc):
    class Counters(ct.Structure):
        _fields_=[('size',ct.c_uint32),('faults',ct.c_uint32),('peak',ct.c_size_t),('rss',ct.c_size_t),('other',ct.c_size_t*6)]
    c=Counters()
    c.size=ct.sizeof(c)
    if not ct.windll.psapi.GetProcessMemoryInfo(ct.c_void_p(int(proc._handle)),ct.byref(c),c.size):
        raise ct.WinError()
    return c.rss / 1e6

for count in (1000,10000,100000):
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'rules.yaml'
        path.write_text('mixed-port: 0\nmode: rule\nrules:\n'+''.join(
            f'  - DOMAIN-SUFFIX,host{i}.example,DIRECT\n' for i in range(count))+'  - MATCH,REJECT\n')
        with subprocess.Popen([Path(sys.argv[1]).resolve(),path],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
            try:
                for line in p.stdout:
                    if line.startswith(b'MIXED '):
                        port=int(line.rsplit(b':',1)[-1])
                        break
                else:
                    raise RuntimeError('no listener')
                time.sleep(.5)
                start=time.perf_counter()
                for _ in range(100):
                    with socket.create_connection(('127.0.0.1',port),2) as s:
                        s.sendall(b'CONNECT miss.example:443 HTTP/1.1\r\nHost: miss.example:443\r\n\r\n')
                        reply=s.recv(256)
                        assert b'403' in reply,reply
                print(count,'RSS MB',round(rss(p),2),'mean CONNECT ms',round((time.perf_counter()-start)*10,3))
            finally:
                p.terminate()
