# Changelog

## 0.0.2

- Add tolerant Mihomo/Clash YAML configuration import (`.yaml`/`.yml` and `-f` flag) while preserving legacy TOML compatibility.
- Add `mixed-port` auto-detection, plain HTTP proxy forwarding, `allow-lan` / `bind-address`, SOCKS5/HTTP authentication, configurable `max-connections`, and SOCKS5 `UDP ASSOCIATE` relay.
- Add `OutboundManager` with pure-Rust `socks5`, `http`/`https`, `shadowsocks` (AEAD), `vmess` (AEAD + TLS/WS/gRPC), `trojan` (TLS/WS/gRPC), `vless` (TCP/TLS/Reality + WS/gRPC), `hysteria2` (QUIC), `tuic` (v5 QUIC), and `wireguard` (Noise_IKpsk2 + `smoltcp` userspace TCP) outbounds.
- Add `proxy-groups` (`select`, `url-test`, `fallback`, `load-balance`), nested group cycle protection, and periodic health checks.
- Upgrade routing engine with O(1) exact-domain maps and reversed-label suffix trie, supporting `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`/`IP-CIDR6` (`no-resolve`), `DST-PORT`, `GEOIP` (`Country.mmdb`), `RULE-SET`, `MATCH`, and `rule`/`global`/`direct` modes.
- Add `proxy-providers` and `rule-providers` (`file` and `http` with cache fallback).
- Add built-in UDP/DoH DNS resolver with caching and Fake-IP reverse lookup pool.
- Add Clash-compatible External Controller REST API (`/version`, `/configs`, `/proxies`, `/proxies/{name}`, `/proxies/{name}/delay`, `/rules`, `/connections`) with Bearer token auth and CORS.

## 0.0.1

- Add SOCKS5 TCP CONNECT and HTTP/1.0 and HTTP/1.1 CONNECT listeners.
- Add ordered exact-domain, domain-suffix, and CIDR rules with direct and reject actions.
- Add loopback listeners, handshake and connection timeouts, and a shared connection limit.
