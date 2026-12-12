# Changelog

## 0.2.0 (candidate)

- Send gRPC request DATA before waiting for response headers to interoperate with deferred-response servers.
- Check full configs without listening. Reject duplicate names and missing inbounds. Identify skipped nodes and report dangling references on load and reload.
- Prevent permanent Fake-IP exhaustion with TTL-aware recency tracking and use the full configured range.
- Reject unresolved Windows capture endpoints and surface dynamic DIRECT conflicts through the controller.
- Increase the full TCP relay downstream buffer from 8 to 32 KiB to reduce I/O calls. Budget 24 KiB more per active tunnel.

## 0.1.9 (candidate)

- Add domain and IP MRS v1 providers with validated cache fallback.
- Reject invalid port values and report ignored log-level and tun.stack fields.
- Migrate Linux TUN registration and propagate packet/stream errors.
- OpenWrt supports optional Host/SNI routing, local MRS, pinned IPv4 node resolution, configurable concurrency and opt-in DNS redirection to the router resolver. Check prerequisites before installation.

## 0.1.8

合并连续域名规则并保留首条匹配及真实序号。精简规则记录，缓存 GEOSITE，修复 DNS 别名、逻辑正则和 IDN 告警。Windows 按物理出口绑定 TUN 出站，加入 Clippy 门禁。增加 Linux TCP redir-port 和 OpenWrt MIPS 构建。

## 0.1.7

- Retain declared rule positions and report inactive GEOSITE and nested logic. Use the same evaluator for TCP, UDP and diagnostics.
- Print recovery outcomes even for empty journals. Preserve damaged metadata on explicit quarantine.
- Preserve AvenRoute.exe and gate signed release artifacts.


## 0.1.6

- Validate explicit Windows capture ranges against known DNS, proxy, listener, DIRECT and adapter addresses before changing routes.
- Record route ownership before installation. On restart, verify process exit and interface identity before cleaning stale entries. Handle console shutdown signals.
- Race upstream TCP connections with staggered starts and per-address timeouts so one unavailable address cannot consume the entire delay budget.
- Reuse explicit authenticated polling connections to reduce TIME_WAIT sockets. Retry dynamic DNS port allocation on UDP conflicts without changing fixed-port errors.
- Check protected release ancestry and asset digests in CI.

## 0.1.5 Windows candidate

- Install explicit IPv4 and IPv6 TUN routes in the Windows active store and remove owned routes on shutdown or setup failure.
- Use GET for delay probes and report the specific stage when a probe times out.
- Report the installed route count separately from adapter readiness.
- Support orderly stop requests from the Windows desktop client and reduce the Wintun ring capacity to 4 MiB.

## 0.1.5-rc.1

- Bring the shared Linux/Windows TUN data plane to a Windows-native candidate.
- Windows waits for Wintun setup before advertising readiness and exits if the capture session fails. Adapter operations use its numeric interface index and an active-only address and MTU configuration.
- Apply the effective MTU to both Windows IP families and bound UDP replies to it. Capture routes and core egress remain externally managed.

## 0.1.4

- Carry forward the XHTTP, encrypted DNS, VMess UDP and Mux.Cool, and REALITY profiles from 0.1.3-rc.3.
- Add an optional BoringSSL Chrome profile for ordinary TLS TCP outbounds, and XUDP for Vision over VLESS TCP + REALITY.
- Add IPv6 forwarding, DNS hijack and direct UDP flow reuse to Windows TUN; system routes still require manual configuration.
- Add a local TCP/UDP DNS listener with Fake-IP, optional system DNS fallback, strict routing policy validation, and controller authentication and request limits.
- Restart health-check scheduling on reload and probe nodes concurrently while preserving fallback priority.

## 0.0.4

- Add pure-Rust UDP-over-Proxy support for `socks5`, `shadowsocks` (AEAD SIP004), `trojan`, `vless` (including Reality), `hysteria2` (QUIC datagram), and `tuic` v5 (QUIC datagram), wired into SOCKS5 `UDP ASSOCIATE`.
- Add Windows Wintun TUN mode (`tun:` YAML section, dynamic `wintun.dll` loader with graceful fallback when absent or non-elevated, IPv4 UDP/DNS packet routing).
- Harden Mihomo YAML parser for real-world airport subscriptions: strip UTF-8 BOM, tolerate `null` collections, and accept both numeric and string ports.

## 0.0.3

- Add 100% pure-Rust `vmess` AEAD outbound (`auto` / `aes-128-gcm` / `chacha20-poly1305` / `none`, TCP / TLS / WS / gRPC).
- Add pure-Rust `h2` Gun gRPC transport (`network: grpc` + `grpc-opts`) for VLESS, Trojan, and VMess.
- Add pure-Rust XTLS Reality TLS 1.3 client (`reality-opts`: `public-key`, `short-id`) for VLESS.
- Add pure-Rust QUIC (`quinn`) outbounds for `hysteria2` (HTTP/3 `/auth` + `0x401` TCP framing) and `tuic` v5 (TLS keying material auth + Connect).
- Add pure-Rust userspace `wireguard` outbound (Noise_IKpsk2 + `smoltcp` IP/TCP stack, no kernel driver required, supports WARP `reserved`).
- Update Mihomo YAML example configuration and expand unit test suite to 14 tests.

## 0.0.2

- Add tolerant Mihomo/Clash YAML configuration import (`.yaml`/`.yml` and `-f` flag) while preserving legacy TOML compatibility.
- Add `mixed-port` auto-detection, plain HTTP proxy forwarding, `allow-lan` / `bind-address`, SOCKS5/HTTP authentication, configurable `max-connections`, and SOCKS5 `UDP ASSOCIATE` relay.
- Add `OutboundManager` with `socks5`, `http`/`https`, `shadowsocks` (AEAD), `trojan` (TLS/WS), and `vless` (TCP/TLS/WS) outbounds.
- Add `proxy-groups` (`select`, `url-test`, `fallback`, `load-balance`), nested group cycle protection, and periodic health checks.
- Upgrade routing engine with O(1) exact-domain maps and reversed-label suffix trie, supporting `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`/`IP-CIDR6` (`no-resolve`), `DST-PORT`, `GEOIP` (`Country.mmdb`), `RULE-SET`, `MATCH`, and `rule`/`global`/`direct` modes.
- Add `proxy-providers` and `rule-providers` (`file` and `http` with cache fallback).
- Add built-in UDP/DoH DNS resolver with caching and Fake-IP reverse lookup pool.
- Add Clash-compatible External Controller REST API (`/version`, `/configs`, `/proxies`, `/proxies/{name}`, `/proxies/{name}/delay`, `/rules`, `/connections`) with Bearer token auth and CORS.

## 0.0.1

- Add SOCKS5 TCP CONNECT and HTTP/1.0 and HTTP/1.1 CONNECT listeners.
- Add ordered exact-domain, domain-suffix, and CIDR rules with direct and reject actions.
- Add loopback listeners, handshake and connection timeouts, and a shared connection limit.