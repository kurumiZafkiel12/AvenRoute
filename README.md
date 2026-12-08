# AvenRoute

A Rust-native proxy core supporting **Mihomo (Clash Meta) YAML import**, multi-protocol outbounds, high-performance routing, built-in DNS/Fake-IP, providers, and Clash External Controller REST API.

## Run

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

### Outbound Protocols & Proxy Groups (100% Pure Rust)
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

A Wintun adapter can forward IPv4 TCP and UDP packets through the routing rules. Enable `tun.enable` with `wintun.dll` beside the executable and run with administrator privileges. System routes must direct the desired traffic to the adapter and keep outbound connections on their physical route. Enable `tun.sniff-tcp` to use HTTP/1 Host and TLS SNI for domain rules. The destination IP and received bytes are preserved. Existing Fake-IP mappings take priority. The optional lookup reads up to 16 KiB for up to 350 ms.

### Routing & Providers
- **Rule Engine**: `DOMAIN` (O(1) hash map), `DOMAIN-SUFFIX` (reversed-label suffix trie), `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR` / `IP-CIDR6` (with `no-resolve`), `DST-PORT`, `GEOIP` (MaxMind `Country.mmdb`), `RULE-SET`, and `MATCH`.
- **Modes**: `rule`, `global`, `direct` (hot-switchable via Clash API).
- **DNS leak prevention**: proxied domains are forwarded directly to upstream proxies without local DNS lookup unless required by a non-`no-resolve` IP/GeoIP rule.
- **Providers**: `proxy-providers` and `rule-providers` (`file` and `http` with local cache fallback; `domain`, `ipcidr`, and `classical` behaviors).

### DNS & Clash External Controller API
- **Built-in DNS (`dns`)**: UDP, DoH (`https://...`), DoT (`tls://...`), and DoQ (`quic://...`) upstreams with in-memory TTL cache, plus Fake-IP mapping (`enhanced-mode: fake-ip`, `fake-ip-range`, `fake-ip-filter`).
  - `nameserver-policy` accepts exact domains, one-level wildcards such as `*.example.com`, and domain suffixes such as `+.example.com`. It also accepts `rule-set:provider-name` for domain rules in a provider and `geosite:category` when `dns.geosite-path` points to a local V2Ray-format `geosite.dat`. Set each value to one server or a list of servers. A matched query stays within its policy list even on failure.
  - DoT and DoQ use certificate verification and port 853 by default. Numeric UDP entries in `default-nameserver` bootstrap their server hostnames. When those entries are absent, the system resolver can resolve the upstream hostname. Use `system` explicitly in a policy or upstream list if desired.
- **External Controller (`external-controller` + `secret`)**: CORS-enabled Clash RESTful API compatible with MetaCubeXD / Yacd:
  - `GET /version`
  - `GET /configs`, `PATCH /configs`
  - `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}`, `GET /proxies/{name}/delay`
  - `GET /rules`
  - `GET /connections`

## Verify on Windows

```powershell
cargo test
cargo build --release
python tests/smoke.py target/release/AvenRoute.exe
```
