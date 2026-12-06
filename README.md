# AvenRoute

A single Rust proxy core with SOCKS5, HTTP CONNECT, and domain/IP routing.

## Run

```powershell
cargo run --locked -- avenroute.example.toml
```

The Windows binary accepts the same config path. With no arguments, it uses the included example defaults.

```powershell
.\avenroute.exe .\avenroute.example.toml
curl.exe --proxy socks5h://127.0.0.1:1080 https://example.com/
curl.exe --proxy http://127.0.0.1:8080 https://example.com/
```

## Routing

Rules are evaluated from top to bottom. The first match chooses `direct` or `reject`. If nothing matches, `default_action` applies.

| Match | Example | Behavior |
|---|---|---|
| `domain` | `api.example.com` | Exact, case-insensitive hostname match |
| `domain_suffix` | `example.com` | Matches the domain and its subdomains |
| `ip_cidr` | `192.0.2.0/24` or `2001:db8::/32` | Matches a literal address or an address returned by DNS |

For a hostname with multiple addresses, the core applies rules to each candidate and only dials allowed addresses. A domain rejection that precedes all CIDR rules can be applied before DNS lookup. Supply internationalized names in ASCII Punycode form.

Version 0.0.1 listens on loopback and permits up to 256 concurrent connections. It uses the operating system resolver. SOCKS5 supports unauthenticated TCP CONNECT. UDP, authentication, TUN, upstream proxy protocols, and Mihomo/sing-box config import are future features.

## Verify on Windows

```powershell
cargo build --locked --release
python tests/smoke.py target/release/avenroute.exe
```
