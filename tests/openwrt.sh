#!/bin/bash
set -eu
ip link set lo up
tmp=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
sed 's/CHANGE-ME/fixture/' openwrt/etc/avenroute.yaml > "$tmp/config"
sed -e "s|^core=.*|core=$1|" -e "s|^cfg=.*|cfg=$tmp/config|" openwrt/usr/libexec/avenroute-lan > "$tmp/start"
for n in 1 2; do
    sh "$tmp/start" lo &
    child=$!
    sleep 2
    iptables -t nat -C AVENROUTE -d 192.0.2.10 -j RETURN
    iptables -t nat -C AVENROUTE -p tcp -j REDIRECT --to-ports 1082
    iptables -t nat -S AVENROUTE
    test "$(iptables -t nat -S PREROUTING | grep -c AVENROUTE)" = 1
    test "$(iptables -t nat -S OUTPUT | grep -c AVENROUTE)" = 0
    kill -TERM "$child"
    wait "$child"
    if iptables -t nat -S | grep AVENROUTE; then exit 1; fi
done
echo 'PASS node exemption, no OUTPUT hook, restart and cleanup'
