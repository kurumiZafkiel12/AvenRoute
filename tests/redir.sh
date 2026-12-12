#!/bin/bash
# Run only in a fresh network namespace.
set -euo pipefail
ip link set lo up
tmp=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
echo "redir-port: 18382
rules: ['IP-CIDR,127.0.0.2/32,DIRECT','MATCH,REJECT']" > "$tmp/config.yaml"
echo ORIGINAL > "$tmp/index.html"
python3 -m http.server 18081 -b 127.0.0.2 -d "$tmp" &
"$1" -f "$tmp/config.yaml" &
proxy=$!
iptables -t nat -A OUTPUT -p tcp --dport 18081 -m owner --uid-owner nobody -j REDIRECT --to-ports 18382
sleep 1
kill -0 "$proxy"
runuser -u nobody -- curl -fsS --noproxy '*' --max-time 4 http://127.0.0.2:18081/ | grep -x ORIGINAL
iptables -t nat -L OUTPUT -nvx | grep REDIRECT | awk '$1>0 {ok=1} END{exit !ok}'
if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:18382/; then exit 1; fi
echo 'PASS Linux TCP REDIRECT + SO_ORIGINAL_DST and direct-listener guard'
