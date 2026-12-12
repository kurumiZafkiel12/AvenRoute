<div align="center">
<img src="assets/icon.svg" width="96" alt="AvenRoute icon">

# AvenRoute

**纯 Rust 代理内核 · Mihomo YAML 导入 · 多协议出站 · Fake-IP DNS**

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE) ![Rust](https://img.shields.io/badge/Rust-DEA584) [![Release](https://img.shields.io/github/v/release/kurumiZafkiel12/AvenRoute)](https://github.com/kurumiZafkiel12/AvenRoute/releases)
</div>

AvenRoute is a Rust-native proxy core. It imports **Mihomo (Clash Meta) YAML** profiles directly, speaks the mainstream proxy protocols with pure-Rust implementations, routes by domain, IP, GeoIP and rule sets, and exposes a Clash-compatible External Controller API for GUI clients such as [Kazenlo](https://github.com/kurumiZafkiel12/Kazenlo).

It also runs on small hardware: the OpenWrt build targets `mipsel_24kc` routers with a reduced feature set (see [OPENWRT.md](OPENWRT.md), 中文安装、配置和回滚说明).

## Highlights

- **Mihomo YAML first** — mixed port, proxy groups, providers, rules and DNS sections are read natively; unsupported proxy types are kept as placeholders with warnings instead of aborting startup, and real-world subscription quirks (BOM, `null` collections, string ports) are tolerated.
- **Pure-Rust protocols** — Shadowsocks (AEAD and 2022), VMess AEAD, Trojan, VLESS with XTLS Reality and Vision, AnyTLS, Hysteria2 and TUIC v5 over QUIC, and a userspace WireGuard stack. No external core process is involved.
- **Routing that explains itself** — domain, suffix, keyword, regex, IP-CIDR, GeoIP, GeoSite, MRS v1 rule sets and nested logic rules, with a diagnostics endpoint that reports which rule matched and why others did not.
- **Built-in DNS** — UDP, DoH, DoT and DoQ upstreams, nameserver policies, Fake-IP mapping, and an optional local UDP/TCP DNS listener.
- **TUN on Windows and Linux** — Wintun forwarding for IPv4/IPv6 TCP and UDP on Windows; an IPv4 data plane on Linux driven by an external privileged helper.
- **Clash External Controller API** — compatible with MetaCubeXD / Yacd style dashboards, with authentication and request limits.

## Download

Prebuilt packages are on the [Releases page](https://github.com/kurumiZafkiel12/AvenRoute/releases). Always verify the download against the attached `SHA256SUMS.txt` before running it.

| Package | What it is |
| --- | --- |
| `AvenRoute-<version>-windows-x86_64.zip` | Windows x64 core (`AvenRoute.exe`) with example configuration |
| `AvenRoute-<version>-windows-x86_64-unsigned-test.zip` | Windows x64 **unsigned test build** — see the warning below |
| `AvenRoute-<version>-openwrt-mipsel_24kc.tar.gz` | OpenWrt router build (file-tree archive, not firmware) plus `OPENWRT.md` |
| `AvenRoute-<version>-source.zip` | Source snapshot for building and review |

> **Unsigned test builds:** some recent Windows packages have no Authenticode signature, so Windows may warn about an unknown publisher. They are for testing only — verify the SHA-256 first, do not replace a trusted Kazenlo core with them, and do not disable signature checks or security protection to run them.

If you want a graphical client instead of the bare core, use [Kazenlo](https://github.com/kurumiZafkiel12/Kazenlo), the Windows desktop controller built around AvenRoute.

## Quick start

With a Mihomo YAML profile (recommended):

```powershell
.\AvenRoute.exe -f .\config.yaml
curl.exe --proxy socks5h://127.0.0.1:7890 https://example.com/
curl.exe --proxy http://127.0.0.1:7890 https://example.com/
```

From source:

```powershell
cargo run -- -f avenroute.example.yaml
```

Legacy TOML configuration (v0.0.1 compatible) still works:

```powershell
cargo run -- avenroute.example.toml
```

With no arguments, AvenRoute starts with the built-in example TOML configuration. Ordinary proxy mode needs no administrator privileges; only TUN mode does (see below).

## Features

### Inbound

- **Mixed port (`mixed-port`)** — auto-detects SOCKS5 (`0x05`) and HTTP on a single port.
- **SOCKS5 (`socks-port`)** — TCP `CONNECT`, `UDP ASSOCIATE`, optional username/password authentication.
- **HTTP (`port`)** — `CONNECT` tunneling, plain HTTP forwarding, optional Basic `Proxy-Authorization`.
- **`allow-lan` & `bind-address`** — bind to loopback or LAN interfaces (`0.0.0.0` / `*` / custom IP).
- **Linux `redir-port`** — transparent TCP redirection that recovers the original destination via `SO_ORIGINAL_DST` (used by the OpenWrt build).

### Outbound protocols

Built-ins: `DIRECT`, `REJECT`, `PASS` (with local listener loopback protection).

| Protocol | Notes |
| --- | --- |
| `socks5`, `http` / `https` | Plain upstream proxies, also usable for dialer-proxy chaining |
| `ss` / `shadowsocks` | AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and Shadowsocks 2022 |
| `vmess` | AEAD (`auto` / `aes-128-gcm` / `chacha20-poly1305` / `none`); TCP, TLS, WS, gRPC, HTTPUpgrade, XHTTP; standard UDP with `udp: true`; Mux.Cool with `mux: true` |
| `trojan` | TLS with optional WS, gRPC, HTTPUpgrade, XHTTP |
| `anytls` | TCP, UDP-over-TCP v2 and TLS session reuse (`server`, `port`, `password`, optional `sni`) |
| `vless` | TCP, TLS, **XTLS Reality** (with Vision and Vision UDP via XUDP), optional WS, gRPC, HTTPUpgrade, XHTTP |
| `hysteria2` / `hy2` | Pure-Rust QUIC via `quinn`, HTTP/3 `/auth`, port hopping ranges |
| `tuic` | TUIC v5 over pure-Rust QUIC, TLS keying material auth |
| `wireguard` / `wg` | Pure-Rust Noise_IKpsk2 plus `smoltcp` userspace IP/TCP stack, no kernel driver required |

Transport details worth knowing:

- **HTTPUpgrade** — `network: httpupgrade` with `httpupgrade-opts` (`host`, `path`, extra `headers`); Mihomo profiles may also use `network: ws` with `ws-opts.v2ray-http-upgrade: true`.
- **XHTTP** — HTTP/2 over TLS or cleartext; `network: xhttp` with `xhttp-opts` (`host`, `path`, `mode`: `packet-up`, `stream-up`, `stream-one`; `auto` selects `packet-up`). HTTP/1.1, HTTP/3, separate download settings and custom upstream padding layouts are not implemented.
- **VMess UDP** keeps its own sessions and supports standard datagrams up to 8174 bytes; XUDP and packet address encoding are not implemented for VMess.
- **REALITY fingerprint** — `client-fingerprint: chrome` or `chrome102` selects a Chrome 102 ClientHello profile; `native` keeps the default REALITY ClientHello.
- **Ordinary TLS Chrome profile** — for HTTPS, Trojan, AnyTLS, VLESS and VMess outbounds, build with `cargo build --release --locked --features chrome-tls` and set `client-fingerprint: chrome`. The optional BoringSSL backend needs a C/C++ toolchain, CMake and libclang; without the feature the default rustls backend is used and the setting only produces a warning. QUIC, UDP relay and REALITY do not use this profile.
- **Vision UDP** works for VLESS over TCP + REALITY via XUDP; each request opens a connection and returns one reply, sessions are not pooled.

### Proxy groups and providers

- **Groups (`proxy-groups`)** — `select`, `url-test`, `fallback`, `load-balance`, nested groups with cycle detection, and `use:` expansion from `proxy-providers`. Health checks run concurrently, restart their schedule on reload, and preserve fallback priority.
- **Providers** — `proxy-providers` and `rule-providers` from `file` or `http` with local cache fallback; `domain`, `ipcidr` and `classical` behaviors. Provider entries are parsed tolerantly, one bad entry does not sink the rest.

### Routing

- **Rule types** — `DOMAIN` (O(1) hash map), `DOMAIN-SUFFIX` (reversed-label suffix trie), `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR` / `IP-CIDR6` (with `no-resolve`), `DST-PORT`, `GEOIP` (MaxMind `Country.mmdb`), `GEOSITE` (local `geosite.dat`), `RULE-SET`, nested logic (`AND` / `OR` / `NOT`), and `MATCH`. Declared rule positions are retained, so diagnostics report the real rule index.
- **MRS rule sets** — MetaCubeX MRS v1 domain and IP providers via `format: mrs` with `behavior: domain` or `ipcidr`. Full builds support HTTP and file providers and can fall back to a previously validated cache when a download fails; OpenWrt accepts local files only.

  ```yaml
  rule-providers:
    sites: {type: file, path: sites.mrs, behavior: domain, format: mrs}
    nets: {type: file, path: nets.mrs, behavior: ipcidr, format: mrs}
  rules:
    - RULE-SET,sites,DIRECT
    - RULE-SET,nets,DIRECT,no-resolve
    - MATCH,REJECT
  ```

- **Modes** — `rule`, `global`, `direct`, hot-switchable through the Clash API.
- **DNS leak prevention** — proxied domains are forwarded to upstream proxies without local DNS lookup unless a non-`no-resolve` IP/GeoIP rule requires it.
- **Strict routing** — `strict-routing: true` rejects invalid policy on startup or reload and rejects unmatched traffic instead of the compatibility default of `DIRECT`. Add an explicit `MATCH` rule if you want a different fallback. Invalid port values are rejected, and ignored fields such as `log-level` and `tun.stack` produce warnings instead of failing silently.

### DNS

- **Upstreams** — UDP, DoH (`https://...`), DoT (`tls://...`) and DoQ (`quic://...`) with an in-memory TTL cache. DoT/DoQ verify certificates and default to port 853.
- **Fake-IP** — `enhanced-mode: fake-ip` with `fake-ip-range` and `fake-ip-filter`; an existing Fake-IP mapping takes priority over sniffed domains.
- **Nameserver policy** — exact domains, one-level wildcards (`*.example.com`), suffixes (`+.example.com`), `rule-set:provider-name`, and `geosite:category` when `dns.geosite-path` points to a local V2Ray-format `geosite.dat`. A matched query stays within its policy list even on failure.
- **Bootstrap** — numeric UDP entries in `default-nameserver` resolve upstream hostnames; without them the system resolver is used. Write `system` explicitly in a policy or upstream list if you want the system resolver, and set `dns.system-resolver-fallback: false` to disable system DNS fallback.
- **Local DNS service** — `dns.enable: true` with `dns.listen: 127.0.0.1:1053` (nested YAML keys) serves UDP/TCP DNS locally, including Fake-IP answers.

### Clash External Controller API

Set `external-controller` (and `secret`) to enable the CORS-enabled Clash REST API, compatible with MetaCubeXD / Yacd:

- `GET /version`
- `GET /configs`, `PATCH /configs`, `PUT /configs` (hot reload)
- `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}`, `GET /proxies/{name}/delay`
- `GET /rules` — ordered raw entries with active status, grouped reasons and counts
- `GET /rules/diagnose?host=example.com&port=443&network=tcp` — reports the one-based matching index and target; zero means the default or mode override
- `GET /connections`, `DELETE /connections` — drains active streams in real time

A controller bound outside loopback requires a nonblank `secret`. The same authentication applies to the diagnostics endpoint.

### Windows TUN

A Wintun adapter forwards IPv4 and IPv6 TCP and UDP through the routing rules. Direct UDP reuses one socket per flow until idle. Enable `tun.enable`, keep `wintun.dll` beside the executable (the core only loads it from there), and run with administrator privileges. Without TUN configured, the executable is a regular proxy and needs no elevation.

- `dns-hijack: ["any:53", "tcp://any:53"]` sends UDP and TCP DNS that reaches the TUN to the built-in resolver.
- `tun.sniff-tcp` uses HTTP/1 Host and TLS SNI for domain rules while preserving the original destination and received bytes.
- Explicit capture ranges (`tun.route-address`) are validated against known DNS, proxy, listener, DIRECT and adapter addresses before routes change. Route ownership is journaled beside the standalone binary (or under `ProgramData/Kazenlo` for managed deployments); run `AvenRoute.exe --recover-tun` with the driver present to clean up after a stale journal, and keep that directory administrator-writable only.
- If TUN is enabled explicitly and adapter or session setup fails, startup fails and listener readiness is withheld — it does not silently fall back.
- The same effective MTU applies to both IP families and the in-process TCP stack (default 1500, clamped to 1280–1500). IPv6 extension headers and fragmented packets are not handled.

> Windows TUN 静态冲突检查仅覆盖 IP-CIDR 类 DIRECT 规则。GEOIP/GEOSITE 指向 DIRECT 时提示动态冲突风险。接管前选择处于运行状态且有默认路由的物理接口，按路由与接口度量值排序。网络切换后请重启内核。域名规则需使用 ASCII Punycode。Use explicit `tun.route-address` networks, keep upstream addresses outside the capture networks, and keep the physical route for all core egress.

### Linux TUN (IPv4 only)

```yaml
tun:
  enable: true
  device: aven0
  auto-route: false
  dns-hijack: ['any:53', 'tcp://any:53']
```

An external privileged helper must create a persistent, single-queue layer-3 TUN named `tun.device` in the core's network namespace (for example `ip tuntap add dev aven0 mode tun user <core-uid>`), assign its IPv4 address and MTU, and bring it up. The core needs read/write access to `/dev/net/tun` and permission to attach, but not root or capabilities. It uses the actual interface MTU; if `tun.mtu` is set it must match. MTU, interface name and TUN configuration changes require a restart.

The core prints `TUN <device>` to stdout once the packet device is ready; that is not a routing readiness signal. The helper owns route installation and cleanup and must keep **all core egress** (direct connections, proxy servers, DNS/bootstrap, health checks) off the capture route. `auto-route` has no effect. If the device cannot attach or its I/O fails, the core exits so the helper can remove capture routes.

IPv4 unicast TCP and UDP go through the normal routing rules, including Fake-IP and optional TCP sniffing. DNS hijack only applies to traffic actually routed into the TUN, and the built-in resolver must be enabled separately; loopback DNS and encrypted DNS are not transparently intercepted. DHCP, broadcast/multicast, LAN discovery/bridging, ICMP and IPv4 fragments are not supported, UDP replies larger than the interface MTU are dropped, and Linux IPv6 is not supported by this data plane — the helper must bypass or block IPv6 rather than route it into the TUN. Keep LAN routes outside the capture for normal LAN access.

### OpenWrt build

The `openwrt` feature produces a reduced core for `mipsel_24kc` routers: Shadowsocks/SS2022, DIRECT and REJECT with basic rules, local MRS rule sets, optional HTTP Host / TLS SNI routing, and transparent IPv4 TCP redirection for a chosen LAN via `redir-port`. It ships with a procd service and iptables scripts. Ordinary UDP and IPv6 are not transparently proxied. Installation, prerequisites and rollback are documented in [OPENWRT.md](OPENWRT.md) （中文）.

## Build and verify

```powershell
cargo test
cargo build --release
python tests/smoke.py target/release/AvenRoute.exe
```

Optional variants:

```powershell
# Chrome TLS fingerprint for ordinary TLS outbounds (needs C/C++ toolchain, CMake, libclang)
cargo build --release --locked --features chrome-tls
```

The Rust package is named `avenroute`; the produced binary is `AvenRoute.exe` on Windows.

## Status and limitations

AvenRoute is under active development and the version number is still 0.1.x. Recent Windows packages may be unsigned test builds, and administrator-level TUN behavior has not been verified on physical Windows hardware for every release — each release note states what was actually tested and what remains unverified. Read the note for the exact version you download, verify its SHA-256, and try TUN changes in a test environment first.

## License

GPL-3.0. See [LICENSE](LICENSE).
