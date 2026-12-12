# AvenRoute

A Rust-native proxy core supporting **Mihomo (Clash Meta) YAML import**, multi-protocol outbounds, high-performance routing, built-in DNS/Fake-IP, providers, and Clash External Controller REST API.

[OpenWrt mipsel 安装、配置和回滚](OPENWRT.md)

Windows TUN 静态冲突检查仅覆盖 IP-CIDR 类 DIRECT 规则。GEOIP/GEOSITE 指向 DIRECT 时提示动态冲突风险。接管前选择处于运行状态且有默认路由的物理接口，按路由与接口度量值排序。网络切换后请重启内核。域名规则需使用 ASCII Punycode。

## MRS rules

Use `format: mrs` with `behavior: domain` or `ipcidr` for [Mihomo MRS v1](https://github.com/MetaCubeX/mihomo/blob/Meta/rules/provider/mrs_reader.go). Full builds support HTTP and file providers. A failed download can reuse a previously validated cache. Check startup warnings or enable strict-routing. OpenWrt accepts local files only.

```yaml
rule-providers:
  sites: {type: file, path: sites.mrs, behavior: domain, format: mrs}
  nets: {type: file, path: nets.mrs, behavior: ipcidr, format: mrs}
rules:
  - RULE-SET,sites,DIRECT
  - RULE-SET,nets,DIRECT,no-resolve
  - MATCH,REJECT
```

## Run

### Validate before startup (full build)

`AvenRoute --check config.yaml` loads providers, validates policy and compiles routes.
It may fetch HTTP providers and resolve hostnames. It does not bind listeners, change
OS routes or open Wintun. Exit status 0 can include warnings. Check stderr and the
warning count. This does not prove ports are free or upstreams reachable.

Supply an explicit inbound (for example `mixed-port: 7890`), an enabled DNS listener
or TUN. Empty files no longer implicitly open port 7890. Proxy and group names must
be unique, including nodes from providers. Missing outbound references warn by
default and fail with `strict-routing: true`. Strict mode also rejects unmatched
traffic. Keep an explicit final `MATCH` rule when migrating.

Windows validates proxy and DNS endpoints against active capture routes at startup
and policy reload. Unresolved endpoints block capture. Check `GET /configs` for
dynamic GEOIP/GEOSITE warnings. Reload does not change the active adapter.

Fake-IP addresses stay reserved for at least 60 seconds after last use. When full,
the pool reuses the oldest idle lease. If all leases are active, new names get
SERVFAIL until a lease expires. For high churn choose `fake-ip-range: 198.18.0.0/15`.

### Mihomo YAML (recommended)

```powershell
cargo run -- -f avenroute.example.yaml
```

Or with the release binary:

```powershell
.\AvenRoute.exe -f .\config.yaml
curl.exe --proxy socks5h://127.0.0.1:7890 https://example.com/
curl.exe --proxy http://127.0.0.1:7890 https://example.com/
```

### Legacy TOML (v0.0.1 compatible)

```powershell
cargo run -- avenroute.example.toml
```

With no arguments, AvenRoute starts with the built-in example TOML configuration.

## Features (v0.0.3)

### Inbound
- **Mixed Port (`mixed-port`)**: auto-detects SOCKS5 (`0x05`) and HTTP on a single port.
- **SOCKS5 (`socks-port`)**: TCP `CONNECT`, `UDP ASSOCIATE`, and optional username/password `authentication`.
- **HTTP (`port`)**: `CONNECT` tunneling, plain HTTP forwarding (`GET`/`POST`/...), and optional Basic `Proxy-Authorization`.
- **`allow-lan` & `bind-address`**: bind to loopback or LAN interfaces (`0.0.0.0` / `*` / custom IP).

### Outbound Protocols & Proxy Groups
- **Built-in**: `DIRECT`, `REJECT`, `PASS` (with local listener loopback protection).
- **Protocols**:
  - `socks5`, `http` / `https`
  - `ss` / `shadowsocks` (AEAD: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`)
  - `vmess` (AEAD: `auto` / `aes-128-gcm` / `chacha20-poly1305` / `none`, TCP / TLS / WS / gRPC / HTTPUpgrade / XHTTP)
  - `trojan` (TLS + optional WS / gRPC / HTTPUpgrade / XHTTP)
  - `anytls` (TCP, UDP-over-TCP v2, and TLS session reuse. Configure `server`, `port`, `password`, and optional `sni`.)
  - `vless` (TCP / TLS / **XTLS Reality** + optional WS / **gRPC** / HTTPUpgrade / XHTTP)
  - `hysteria2` / `hy2` (pure-Rust QUIC via `quinn`, HTTP/3 `/auth` + TCP stream framing)
  - `tuic` (TUIC v5 over pure-Rust QUIC via `quinn`, TLS keying material auth + Connect)
  - `wireguard` / `wg` (pure-Rust Noise_IKpsk2 + `smoltcp` userspace IP/TCP stack, no kernel driver required)
- **Proxy Groups (`proxy-groups`)**: `select`, `url-test`, `fallback`, `load-balance`, nested groups with cycle detection, and `use:` expansion from `proxy-providers`.
- Unsupported proxy types in imported YAML are gracefully preserved as placeholders with warnings instead of aborting startup.

For HTTPUpgrade, use `network: httpupgrade` with `httpupgrade-opts` for `host`, `path` and additional `headers`. Mihomo profiles can also use `network: ws` with `ws-opts.v2ray-http-upgrade: true`.

XHTTP supports HTTP/2 over TLS or cleartext HTTP/2. Use `network: xhttp` and `xhttp-opts` with `host`, `path`, and `mode` (`packet-up`, `stream-up`, or `stream-one`). `auto` selects `packet-up`. HTTP/1.1, HTTP/3, separate download settings, and custom upstream padding layouts are currently outside this implementation.

VMess supports standard UDP packets with `udp: true`. Set `mux: true` on a VMess node to carry multiple TCP connections on a shared Mux.Cool session. VMess UDP keeps its own sessions and supports standard datagrams up to 8174 bytes. XUDP and packet address encoding are outside this implementation.

For REALITY outbounds, `client-fingerprint: chrome` or `chrome102` selects a Chrome 102 ClientHello profile. `native` retains the default REALITY ClientHello.

### Windows TUN

A Wintun adapter can forward IPv4 and IPv6 TCP and UDP packets through the routing rules. Direct UDP reuses a socket per flow until idle. IPv6 extension headers and fragmented packets are not handled. Enable `tun.enable` with `wintun.dll` beside the executable and run with administrator privileges. `auto-route` is not implemented: system routes must direct the desired traffic to the adapter and keep outbound connections on their physical route. For traffic already reaching TUN, `dns-hijack: ["any:53", "tcp://any:53"]` sends UDP and TCP DNS respectively to the built-in resolver.

Enable `tun.sniff-tcp` to use HTTP/1 Host and TLS SNI for domain rules. The original destination and received bytes are preserved; an existing Fake-IP mapping takes priority.

When Windows TUN is enabled explicitly, adapter or session setup failure is fatal and listener readiness is withheld. The core only loads Wintun from alongside its executable. Windows uses the same effective MTU on both IP families and the in-process TCP stack (default 1500; configured values are clamped to 1280–1500). For a portable TUN trial use the bundled signed amd64 driver and keep the physical route for all core egress. Without TUN configured, the executable runs as a regular proxy without requiring an administrator.

### Linux TUN (IPv4 only)

```yaml
tun:
  enable: true
  device: aven0
  auto-route: false
  dns-hijack: ['any:53', 'tcp://any:53']
```

An external privileged helper must create a persistent, single-queue layer-3 TUN named `tun.device` in the core's network namespace (for example, `ip tuntap add dev aven0 mode tun user <core-uid>`), assign its IPv4 address and MTU, and bring it up. The core needs read/write access to `/dev/net/tun` and permission to attach to that interface, but does not need root or capabilities. It uses the actual interface MTU; if `tun.mtu` is set it must match. MTU, interface name, and TUN configuration changes require a restart.

The core prints `TUN <device>` to stdout once the packet device is ready. This is not a routing readiness signal. The helper owns route installation and cleanup, and must keep **all core egress** (including direct connections, proxy servers, DNS/bootstrap and health checks) off the capture route. `auto-route` has no effect. If the device cannot attach or its I/O fails, the Linux core exits so the helper can remove capture routes.

IPv4 unicast TCP and UDP go through the existing routing rules, including Fake-IP and optional TCP sniffing. DNS hijack applies only to matching traffic actually routed into the TUN; enable/configure the built-in DNS resolver separately. Loopback DNS and encrypted DNS are not transparently intercepted by the example rules. DHCP, broadcast/multicast, LAN discovery/bridging, ICMP and IPv4 fragments are not supported. Keep LAN routes outside capture for normal LAN access. UDP replies larger than the interface MTU are dropped. Linux IPv6 is not supported by this data plane: the helper must decide whether to bypass or block IPv6, not route it into the TUN.

### Routing & Providers
- **Rule Engine**: `DOMAIN` (O(1) hash map), `DOMAIN-SUFFIX` (reversed-label suffix trie), `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR` / `IP-CIDR6` (with `no-resolve`), `DST-PORT`, `GEOIP` (MaxMind `Country.mmdb`), `RULE-SET`, and `MATCH`.
- **Modes**: `rule`, `global`, `direct` (hot-switchable via Clash API).
- **DNS leak prevention**: proxied domains are forwarded directly to upstream proxies without local DNS lookup unless required by a non-`no-resolve` IP/GeoIP rule.
- **Providers**: `proxy-providers` and `rule-providers` (`file` and `http` with local cache fallback; `domain`, `ipcidr`, and `classical` behaviors).
- **Strict Mihomo routing**: set `strict-routing: true` to reject invalid policy on startup or reload and reject unmatched traffic instead of using the compatibility default of `DIRECT`. Use an explicit `MATCH` rule if you want a different fallback.

### DNS & Clash External Controller API
- **Built-in DNS (`dns`)**: UDP, DoH (`https://...`), DoT (`tls://...`), and DoQ (`quic://...`) upstreams with in-memory TTL cache, plus Fake-IP mapping (`enhanced-mode: fake-ip`, `fake-ip-range`, `fake-ip-filter`).
  - `nameserver-policy` accepts exact domains, one-level wildcards such as `*.example.com`, and domain suffixes such as `+.example.com`. It also accepts `rule-set:provider-name` for domain rules in a provider and `geosite:category` when `dns.geosite-path` points to a local V2Ray-format `geosite.dat`. Set each value to one server or a list of servers. A matched query stays within its policy list even on failure.
  - DoT and DoQ use certificate verification and port 853 by default. Numeric UDP entries in `default-nameserver` bootstrap their server hostnames. When those entries are absent, the system resolver can resolve the upstream hostname. Use `system` explicitly in a policy or upstream list if desired.
- Enable the local UDP/TCP DNS service with `dns.enable: true` and `dns.listen: 127.0.0.1:1053` (nested YAML keys). Point your DNS client to that address to use Fake-IP. Set `dns.system-resolver-fallback: false` to disable system DNS fallback.
- **External Controller (`external-controller` + `secret`)**: CORS-enabled Clash RESTful API compatible with MetaCubeXD / Yacd:
  - `GET /version`
  - `GET /configs`, `PATCH /configs`
  - `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}`, `GET /proxies/{name}/delay`
  - `GET /rules`
  - `GET /connections`

A controller bound outside loopback requires a nonblank `secret`.

For supported ordinary TLS TCP outbounds (HTTPS, Trojan, AnyTLS, VLESS and VMess), build with `cargo build --release --locked --features chrome-tls` and set `client-fingerprint: chrome`. The optional BoringSSL backend requires a C/C++ toolchain, CMake and libclang. Without the feature, the default rustls backend is unchanged and the setting produces a warning. QUIC, UDP relay, and REALITY do not use this ordinary TLS profile.

Vision UDP is supported for VLESS over TCP + REALITY via XUDP. The current exchange opens a connection for each request and returns one reply; it does not pool Vision UDP sessions.

## Verify on Windows

```powershell
cargo test
cargo build --release
python tests/smoke.py target/release/AvenRoute.exe
```
### Windows 0.1.7

Use AvenRoute.exe. The Rust package remains avenroute. GET /rules includes ordered raw entries, active status, grouped reasons and counts. GET /rules/diagnose?host=example.com&port=443&network=tcp reports the one-based matching index and target. Zero means the default or mode override. The same controller authentication applies.

GEOSITE uses geosite-path (alias geodata-path), then a local file provider with matching category name and behavior domain, then geosite.dat beside the configuration. Nested AND, OR and NOT support NETWORK, DST-PORT, domain tests, CIDR, GEOSITE and GEOIP. Missing country data disables logical country checks to avoid inverting an unavailable lookup. Supply Country.mmdb as well as geosite.dat for such profiles. Ordinary GEOIP keeps its existing best-effort country lookup. An active entry denotes successful compilation, not guaranteed DNS or database coverage.


Use explicit tun.route-address networks and keep upstream addresses outside capture networks. Route ownership is journaled beside the standalone binary or under ProgramData/Kazenlo for managed deployments. Run AvenRoute.exe --recover-tun with the driver present to handle a stale journal after the owning process exited. Keep the directory administrator-writable only. Recovery can refuse to act on a changed interface. Verify cleanup on the target Windows host.
