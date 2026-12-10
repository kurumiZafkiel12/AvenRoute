#!/usr/bin/env bash
# CI only: root prepares the devices and policy, but the core runs as the runner user.
set -euo pipefail

executable=$1
uid=$2
gid=$3
[[ $uid != 0 ]]
client="aven-tun-client-$$"
peer="aven-tun-peer-$$"
cleanup() {
    ip netns del "$client" 2>/dev/null || true
    ip netns del "$peer" 2>/dev/null || true
}
trap cleanup EXIT

ip netns add "$client"
ip netns add "$peer"
ip -n "$client" link add uplink type veth peer name fixture netns "$peer"
ip -n "$client" addr add 192.0.2.1/24 dev uplink
ip -n "$peer" addr add 192.0.2.2/24 dev fixture
ip -n "$client" link set lo up
ip -n "$peer" link set lo up
ip -n "$client" link set uplink up
ip -n "$peer" link set fixture up
ip -n "$client" tuntap add dev aventest mode tun user "$uid"
ip -n "$client" addr add 198.18.0.1/32 dev aventest
ip -n "$client" link set aventest mtu 1400 up
# A relayed reply enters at the TUN but the same source IP is reachable via veth.
ip netns exec "$client" sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.aventest.rp_filter=0

# Only the test client (UID 0) uses this capture table. All core sockets use main.
ip -n "$client" route add default dev aventest src 198.18.0.1 table 100
ip -n "$client" rule add pref 100 uidrange 0-0 lookup 100
ip -n "$client" -4 route get 192.0.2.2 uid 0 | grep -q 'dev aventest'
ip -n "$client" -4 route get 192.0.2.2 uid "$uid" | grep -q 'dev uplink'

ip netns exec "$client" python3 -u "$(dirname "$0")/linux_tun.py" "$executable" "$uid" "$gid" "$peer"
