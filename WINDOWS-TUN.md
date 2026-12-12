# AvenRoute Windows x64 TUN

本候选版基于 Hermes 的 `fix/linux-tun` 分支。普通代理模式可直接运行，Wintun 模式需要 Windows 管理员权限。便携包随附 Wintun 0.14.1 的 amd64 DLL 和许可文本。

## 普通代理

完整解压，然后在 PowerShell 中运行：

    .\AvenRoute.exe -f .\avenroute.example.yaml

## Wintun

1. 复制示例 YAML，在有管理员权限的 PowerShell 中使用复制件启动。
2. 在配置中添加或编辑顶层 `tun` 节：

       tun:
         enable: true
         device: AvenRoute
         mtu: 1500
         auto-route: false

3. 进程输出 `TUN <设备名>` 表示已打开 Wintun 会话。捕获路由需要由外部管理。配置路由时需让内核自身的出站、DNS 和健康检查保持走物理出口。
4. 先用单个测试目的地址确认包能通，再扩大捕获范围。可选 `dns-hijack: ["any:53", "tcp://any:53"]` 作用于已经进入 TUN 的流量。
5. 在前台按 Ctrl+C 停止。由外部配置的路由也应由同一工具清理。

启动失败时，先看 stderr；明确启用 TUN 时，内核会在驱动、网卡地址、MTU 或会话配置失败后退出。无管理员 Windows 实测覆盖缺 DLL、无效 DLL、拒绝当前目录的 DLL，以及退出后端口释放。实际接管网卡和管理员退出恢复仍待验收。

[Wintun 官方文档与驱动](https://www.wintun.net/)

### 0.1.7 恢复输出

`AvenRoute.exe --recover-tun` 成功输出 TUN-RECOVERED 和计数（包含 0），失败输出 TUN-RECOVERED-FAILED 和原因。损坏记录可用 `AvenRoute.exe --recover-tun --force` 在取得排他锁后隔离。无法确认归属的路由不会被删除，请用 netsh 和 Get-NetAdapter 复查。便携版客户端要求受保护的 Program Files 一级子目录，系统代理作用于当前提权账户。
