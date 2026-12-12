#!/bin/bash
# Run only in a fresh network namespace.
set -euo pipefail
ip link set lo up
tmp=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
# MRS v1 single-segment suffix fixture in a Zstandard raw block.
python3 - "$tmp/site.mrs" <<'PY'
from pathlib import Path
from struct import pack
import sys
data=b'MRS\1\0'+pack('>QQBQQQQQ',1,0,1,1,10,1,106,3)+b'a.+'
Path(sys.argv[1]).write_bytes(b'\x28\xb5\x2f\xfd\x20'+bytes([len(data)])+(len(data)*8+1).to_bytes(3,'little')+data)
PY
echo "redir-port: 18382
max-connections: 256
sniff-tcp: true
rule-providers:
  sites: {type: file, format: mrs, behavior: domain, path: site.mrs}
rules: ['RULE-SET,sites,REJECT','IP-CIDR,127.0.0.2/32,DIRECT','MATCH,REJECT']" > "$tmp/config.yaml"
echo ORIGINAL > "$tmp/index.html"
python3 -m http.server 18081 -b 127.0.0.2 -d "$tmp" &
"$1" -f "$tmp/config.yaml" &
proxy=$!
iptables -t nat -A OUTPUT -p tcp --dport 18081 -m owner --uid-owner nobody -j REDIRECT --to-ports 18382
sleep 1
kill -0 "$proxy"
runuser -u nobody -- curl -fsS --noproxy '*' --max-time 4 http://127.0.0.2:18081/ | grep -x ORIGINAL
if runuser -u nobody -- curl -fsS --noproxy '*' --max-time 4 -H 'Host: sub.a' http://127.0.0.2:18081/; then exit 1; fi
echo 'PASS HTTP Host MRS rejection before IP rule'
iptables -t nat -L OUTPUT -nvx | grep REDIRECT | awk '$1>0 {ok=1} END{exit !ok}'
if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:18382/; then exit 1; fi
echo 'PASS Linux TCP REDIRECT + SO_ORIGINAL_DST and direct-listener guard'
