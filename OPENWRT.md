# AvenRoute 0.1.8 · OpenWrt

适配 ramips/mt7621 一类 mipsel_24kc、MIPS32r2 小端软浮点、musl 的设备。构建使用 OpenWrt 24.10.4 工具链。不要给大端 MIPS、ARM、x86 或其他 ABI 安装此归档。归档为文件树，不能交给 opkg install。设备上先查 `opkg print-architecture`、`ls /lib/ld-musl-mipsel-sf.so.1`、`ip link` 和 `iptables -t nat -S`。需要 procd、iptables 的 nat、REDIRECT 和 addrtype 支持。fw4 上需可工作的 iptables-nft 兼容层。

## 首次安装

在独立测试路由器操作，保留本地管理通道。核对发布页 SHA256SUMS.txt 后上传压缩包到 /tmp。先备份同名文件，升级时尤其要保留 /etc/avenroute.yaml 和 /etc/config/avenroute。下列命令只用于首次安装。

```sh
cd /tmp
tar -tzf AvenRoute-0.1.8-openwrt-mipsel_24kc.tar.gz
test ! -e /etc/avenroute.yaml && test ! -e /etc/config/avenroute && tar -C / -xzf AvenRoute-0.1.8-openwrt-mipsel_24kc.tar.gz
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

替换示例的节点 IP、端口、密码与加密方式。SS2022 使用与算法长度相符的 Base64 密钥。节点只能填写 IP，避免域名解析漂移使旁路列表过期。--firewall 首行为 redir-port，之后是全部 IPv4 节点，不打印密码。核对每个节点都有 RETURN 且早于 REDIRECT。修改配置或重载防火墙后执行 `/etc/init.d/avenroute restart`。禁止对 WAN 放开透明端口。

只在指定 LAN 接口的 PREROUTING 接管 IPv4 TCP。路由器自身流量、节点 IPv4、路由器本地地址、常见私网和保留网段旁路。UDP、IPv6 和 DNS 不被透明接管。透明入口拿到原目标 IP 和端口，无法还原域名。IP-CIDR、DST-PORT、MATCH 按顺序匹配，动作支持节点名、DIRECT、REJECT。可选 socks-port 和 mixed-port 仅监听环回，支持 SOCKS5 CONNECT 和 HTTP CONNECT，客户端传入域名时可匹配 DOMAIN 和 DOMAIN-SUFFIX。无节点时显式设置 rules: ['MATCH,DIRECT']。最多同时 128 个连接。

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
