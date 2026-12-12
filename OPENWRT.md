# AvenRoute 0.1.9 · OpenWrt

适配 ramips/mt7621 一类 mipsel_24kc、MIPS32r2 小端软浮点、musl 的设备。构建使用 OpenWrt 24.10.4 工具链。不要给大端 MIPS、ARM、x86 或其他 ABI 安装此归档。归档为文件树，不能交给 opkg install。设备上先查 `opkg print-architecture`、`ls /lib/ld-musl-mipsel-sf.so.1`、`ip link` 和 `iptables -t nat -S`。需要 procd、iptables 的 nat、REDIRECT 和 addrtype 支持。fw4 上需可工作的 iptables-nft 兼容层。

## 3A 安装前检查

这不是固件。将归档放到设备 /tmp，先在临时目录解包并核对实际 LAN 接口。检查失败请停止。通过只说明先决条件满足，仍需在隔离网络上验证转发和清理。

```sh
cd /tmp
d=$(mktemp -d) && tar -C "$d" -xzf AvenRoute-0.1.9-openwrt-mipsel_24kc.tar.gz &&
  sh "$d/usr/libexec/avenroute-preflight" br-lan "$d/usr/bin/AvenRoute"
```

## 可选分流

在 /etc 放置已核验的 MRS v1 文件，修改 YAML。路由器只读本地文件，路径相对配置所在目录。压缩文件合计最多 8 MiB，Zstd 窗口上限 8 MiB，单个解压上限 4 MiB，索引合计最多 16 MiB。峰值内存高于索引大小。

```yaml
sniff-tcp: true
rule-providers:
  sites: {type: file, format: mrs, behavior: domain, path: sites.mrs}
  nets: {type: file, format: mrs, behavior: ipcidr, path: nets.mrs}
rules:
  - RULE-SET,sites,DIRECT
  - RULE-SET,nets,DIRECT,no-resolve
  - MATCH,edge
```

仅尝试识别明文 HTTP/1.1 Host 和首条 TLS 记录的 SNI，最多等待 300 ms，读取上限 8 KiB。提示只用于匹配，连接仍发往原 IP。ECH、分片或无域名时请保留 IP 规则。客户端可自报域名，请勿将此用作访问控制。

确认路由器本地解析器在 LAN 地址监听 TCP 和 UDP 53、上游解析可用后，可执行 `uci set avenroute.main.redirect_dns=1 && uci commit avenroute && /etc/init.d/avenroute restart`。这将把指定 LAN 上 IPv4 明文 DNS 重定向到本机 53 端口。设为 0 并重启即可关闭。DoH、DoT 和其他 UDP 不在此范围。

## 首次安装

在独立测试路由器操作，保留本地管理通道。核对发布页 SHA256SUMS.txt 后上传压缩包到 /tmp。先备份同名文件，升级时尤其要保留 /etc/avenroute.yaml 和 /etc/config/avenroute。下列命令只用于首次安装。

```sh
cd /tmp
tar -tzf AvenRoute-0.1.9-openwrt-mipsel_24kc.tar.gz
test ! -e /etc/avenroute.yaml && test ! -e /etc/config/avenroute && tar -C / -xzf AvenRoute-0.1.9-openwrt-mipsel_24kc.tar.gz
/usr/bin/AvenRoute --version
vi /etc/avenroute.yaml
chmod 600 /etc/avenroute.yaml
uci set avenroute.main.interface='br-lan'
uci commit avenroute
/usr/bin/AvenRoute --check /etc/avenroute.yaml
/usr/bin/AvenRoute --firewall /etc/avenroute.yaml
/etc/init.d/avenroute enable
/etc/init.d/avenroute start
logread -e avenroute
iptables -t nat -S AVENROUTE
```

替换示例的节点 IP、端口、密码与加密方式。SS2022 使用与算法长度相符的 Base64 密钥。节点可写 IP 或域名。域名在启动时固定一个 IPv4，防火墙使用实际运行进程给出的地址。DNS 变更后重启，预览可能与运行时不同。--firewall 首行为 redir-port，之后是全部 IPv4 节点，不打印密码。核对每个节点都有 RETURN 且早于 REDIRECT。修改配置或重载防火墙后执行 `/etc/init.d/avenroute restart`。禁止对 WAN 放开透明端口。

只在指定 LAN 接口的 PREROUTING 接管 IPv4 TCP。路由器自身流量、节点 IPv4、路由器本地地址、常见私网和保留网段旁路。默认不接管 DNS。普通 UDP 和 IPv6 不接管。透明入口默认只使用原目标 IP 和端口。IP-CIDR、DST-PORT、MATCH 按顺序匹配，动作支持节点名、DIRECT、REJECT。可选 socks-port 和 mixed-port 仅监听环回，支持 SOCKS5 CONNECT 和 HTTP CONNECT，客户端传入域名时可匹配 DOMAIN 和 DOMAIN-SUFFIX。无节点时显式设置 rules: ['MATCH,DIRECT']。max-connections 范围 1 到 4096，默认 128。先核对文件描述符限制和内存。

从 LAN 主机访问自己控制的 HTTP 服务，核对出口和链计数。再停止服务确认恢复直连。

```sh
iptables -t nat -nvL AVENROUTE
/etc/init.d/avenroute stop
/etc/init.d/avenroute disable
iptables -t nat -S | grep AVENROUTE
# 如强制断开服务仍残留专用链
/usr/libexec/avenroute-lan --clean
```

CI 构建步骤见 .github/workflows/openwrt.yml。开发机可用 `cargo test --locked --no-default-features --features openwrt`。发布版名称和版本与桌面端内核一致。
