"""Test real MetaCubeX geosite/cn.mrs and geoip/cn.mrs without external proxy traffic.
Usage: python tests/mrs.py <AvenRoute> <geosite.mrs> <geoip.mrs>
"""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import build_opener, ProxyHandler

exe = Path(sys.argv[1]).resolve()
sites, ips = [Path(p).read_bytes() for p in sys.argv[2:]]
opener = build_opener(ProxyHandler({}))


class Handler(BaseHTTPRequestHandler):
    data = sites

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', str(len(self.data)))
        self.end_headers()
        self.wfile.write(self.data)


def check(root, url):
    cfg = root / 'test.yaml'
    cfg.write_text(f"""mixed-port: 0
external-controller: 127.0.0.1:0
strict-routing: true
mode: rule
rule-providers:
  sites: {{type: http, url: '{url}', format: mrs, behavior: domain, path: cache.mrs}}
  nets: {{type: file, path: nets.mrs, format: mrs, behavior: ipcidr}}
rules:
  - DOMAIN,override.baidu.com,DIRECT
  - RULE-SET,sites,REJECT
  - RULE-SET,nets,DIRECT,no-resolve
  - MATCH,REJECT
""")
    env = dict(os.environ, NO_PROXY='127.0.0.1', no_proxy='127.0.0.1')
    with subprocess.Popen([exe, cfg], cwd=root, env=env, stdout=subprocess.PIPE, encoding='utf8') as p:
        try:
            for line in p.stdout:
                if line.startswith("API "):
                    base = line.split()[1]
                    break
            else:
                raise RuntimeError('controller failed to start')
            for host, index, target in [('override.baidu.com',1,'DIRECT'),('www.baidu.com',2,'REJECT'),
                                        ('223.5.5.5',3,'DIRECT'),('192.0.2.1',4,'REJECT'),
                                        ('baidu.com.example.invalid',4,'REJECT')]:
                with opener.open(f'{base}/rules/diagnose?host={host}&port=80&network=tcp',timeout=5) as r:
                    result = json.load(r)
                assert (result['index'], result['target']) == (index, target), (host, result)
            assert (root/'cache.mrs').read_bytes()==sites
        finally:
            p.terminate()
            p.wait(timeout=5)


with TemporaryDirectory() as d, ThreadingHTTPServer(('127.0.0.1',0), Handler) as server:
    root = Path(d)
    (root/'nets.mrs').write_bytes(ips)
    url = f'http://127.0.0.1:{server.server_port}/sites.mrs'
    Thread(target=server.serve_forever,daemon=True).start()
    check(root,url)
    print('PASS MRS 5/5: HTTP domain, file IP, no-resolve and first-match')
    Handler.data = sites[:16]
    check(root,url)
    print('PASS invalid download preserved the last valid MRS cache')
    server.shutdown()
    server.server_close()
    check(root,url)
    print('PASS offline replay')
