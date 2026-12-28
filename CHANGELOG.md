# RillRoute 版本记录

## v0.3.0

- 补充通过原生 CI 及跨平台构建门禁的自动 Release、SHA256SUMS.txt、语言统计及下游迁移指南；移除宿主专用域名的核心硬编码。

- 可选 WireGuard 出站支持 IPv4、IPv6、隧道内 DNS、会话复用和密钥轮换。Linux 内核对端已验证双向 TCP、UDP 与原连接跨换钥收发。
- Linux TUN 与宿主注入设备共享透明分流、DNS 劫持、Fake-IP 回包还原与精准断连。路由由宿主管理。
- 用户态 TCP 按 16、32、64 KiB 单向窗口分档，收发缓冲与并发数共用引擎配额。
- 增加可运行的 router-embed 示例、双档体积检查及独立内核对端回归。

- VLESS 可选 REALITY 与 XTLS-Vision，支持单会话 XUDP 和内层 TLS 1.3 的双向直通。
- TPROXY 透明回包套接字按会话复用。畸形数据报计入错误统计，后续报文继续转发。

## v0.2.0

- 增加有界 UDP 会话、SOCKS5 关联和可选 Linux 双栈 TPROXY。Fake-IP 回包保留客户端原始目标。
- 热重载和智能选优共用出口复核逻辑，保留路径未变的 TCP 与 UDP 流。
- 使用纯 Rust QUIC 套件，支持 Hysteria2 数据报、TUIC v5 原生数据报及单向流。
- 控制器支持四种 WebSocket 实时流、精确来源白名单、私网预检和分段读取超时。
- [构建体积、环回测试和运行边界](docs/phase2.md)

## v0.1.0

RillRoute 首个独立内核版本提供 Rust 库和轻量 CLI，使用单线程异步运行时和纯 Rust 协议实现。

- YAML 离线校验和直接启动。配置出错或新增监听器绑定失败时保留原服务。
- TCP 连接按实际出口重评估。保留可复用的策略组选择和 Fake-IP 映射。
- 四并发探测、延迟容差、自动回退和负载均衡。
- 内置 13 组按需解码的 MRS 域名数据，支持编译时裁切。
- 独立 REST 控制器支持节点选择、运行模式、健康检查、连接管理和配置热重载。

AArch64 musl 全功能发布构建为 3,388,136 字节，XZ 为 1,817,948 字节。Windows GNU 发布版使用 example.yaml 空闲 60 秒后的工作集为 6.54 MiB。不同设备、数据集和负载下的内存会变化。

本版代理入站以 TCP 为主。DNS 支持 UDP 与 TCP。通用 UDP 转发、WebSocket 推送、TUN 和 Web UI 尚未提供。
