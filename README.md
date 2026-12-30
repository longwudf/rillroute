# RillRoute

**纯 Rust · 零 GC · 超轻量跨平台代理与智能分流内核**

RillRoute 面向低内存路由器、嵌入式 Linux、容器和桌面客户端。单线程 Tokio 运行时配合连接配额、按需解码的域名规则和有界缓存，控制常驻开销。

| v0.7.0 · AArch64 Linux musl 本地构建 | 默认路由器档 | 全功能档 |
|---|---:|---:|
| 静态 ELF | 3.445 MiB | 3.677 MiB |
| XZ，单线程级别 6 | 1.823 MiB | 1.925 MiB |

- **精准断连**。切换策略或热重载时重算活动 TCP 与 UDP 流的实际出口，保留仍经同一出口的连接。节点端点、凭据或链式拨号路径变化会触发重评估。
- **智能选优**。支持 select、url-test、fallback、load-balance，自动测试共用四个并发槽位，并通过延迟容差降低频繁切换。
- **低内存**。CLI 在 Linux 按内存容量选择 64、160 或 256 个连接槽位。其他平台默认 160 个。真机 RSS 需按具体负载测量。
- **可嵌入**。应用可直接使用 [rillroute-core](crates/rillroute-core)，自行管理运行时、存储和界面。

v0.6.1 的 WSL2 Linux x86_64 隔离环回实测，DIRECT 和 Vision 内层 TLS 1.3 单流回显分别为 106.65 和 109.15 MB/s。六种路径的 64 条轻载流峰值 RSS 为 4208–6380 KiB。环境为 Ryzen 5 7500F，路由器 WAN 表现需另测。详见[复现步骤与完整数据](docs/benchmarks.md)。

[下载多平台构建](https://github.com/longwudf/rillroute/releases) · [下游迁移与回滚指南](docs/migration.md)

## v0.7.0 路由器集成

节点域名可按订阅使用独立 DNS 上游。宿主可读取 DNS、Fake-IP 和逐监听器健康状态，复用私有 CA 并注入覆盖外部 classical 规则集的精确 GeoIP 匹配。新增 WebSocket Early Data 和 HTTPUpgrade。默认配置在大端和小端 MIPS 上执行编译检查。参阅[配置](docs/configuration.md)和[迁移指南](docs/migration.md)。

## v0.6.1 混合握手与双向直通

可选的 REALITY 和 Vision 支持在一次 TLS 1.3 握手中协商 X25519MLKEM768 或 X25519。默认路由器构建不包含 ML-KEM。隔离测试中，Xray-core 25.6.8 与 26.12.22 分别协商传统组与混合组，均通过 TCP、XUDP 和内层 TLS 1.3 双向直通验证。外层支持一次 [HelloRetryRequest](docs/vless.md)，已通过本地受控握手回归。

## 运维与部署

HTTPS 规则集支持异步刷新、失败退避和 CLI 离线缓存。支持 systemd、OpenWrt procd 与非 root 容器。发布页提供三种架构的 ipk 和 APK v3 包。

[部署与卸载](docs/deployment.md) · [真实对端验证及版本边界](docs/interop.md) · [配置说明](docs/configuration.md)

## 快速开始

在工作区根目录使用 Rust 1.96.0 和 Cargo。Windows 可用 GNU 工具链配 MinGW-w64 或 MSVC 配 Visual Studio C++ 链接工具。

```sh
cargo build --locked --release -p rillroute
./target/release/rillroute -t -f configs/minimal.yaml
./target/release/rillroute -f configs/minimal.yaml
```

最小配置只在本机 7890 端口提供 HTTP 和 SOCKS5 TCP 入站，默认直连。Windows 使用 `target\release\rillroute.exe`。启用本地 DNS 和 REST 可选用 [example.yaml](configs/example.yaml)。使用 Ctrl+C 关闭，Unix 下可发送 SIGHUP 重载。

v0.4.0 支持 Hysteria2 Salamander、REALITY 密钥更新、DNS over TLS、缓存清理与单个规则集刷新。非透明 DIRECT TCP 及延迟探测仅允许公网目标；透明代理/TUN 仍支持局域网访问。控制器 WebSocket 客户端须应答 Ping。未知混淆类型会触发配置错误。

## 构建选项

核心库默认不启用可选能力。CLI 默认关闭 tproxy、reality、vision、wireguard 和 tun，其余开关默认开启，监听器按 YAML 配置启动。

| Feature | 内容 |
|---|---|
| yaml | 主配置加载与校验，命令行读取文件需要此项 |
| dns | DNS UDP/TCP 监听、DoH、DoT、Fake-IP、域名策略 |
| redirect | Linux IPv4/IPv6 TCP REDIRECT |
| quic | Hysteria2 和 TUIC v5 |
| embedded-geosite | 13 组内置 MRS 数据 |
| controller | CLI 的独立 REST 控制器 |
| controller-ws | 实时流量、连接、内存和日志订阅 |
| udp | SOCKS5 关联、按内存分档的会话表和 UDP 出站 |
| tproxy | 可选 Linux IPv4/IPv6 透明 TCP 与 UDP 入站 |
| reality | VLESS REALITY 客户端、X25519 认证、双群组协商和可选 ClientHello 模板 |
| wireguard | 可选双栈 WireGuard TCP/UDP 出站，支持隧道内 DNS |
| tun | 可选 Linux 原生 TUN 与宿主 IP 设备注入，支持 Fake-IP 和 DNS 劫持 |
| vision | VLESS XTLS-Vision 流控和内层 TLS 直通，与 udp 组合支持 XUDP |

[WireGuard](docs/wireguard.md) 与 [TUN](docs/tun.md) 共享轻量用户态 TCP 栈，按内存分档限制收发缓冲。可通过 `--features wireguard,tun` 同时开启。TUN 路由由宿主配置，Windows 与 macOS 需由宿主注入设备。

需要 REALITY 和 Vision 时使用 `cargo build --locked --release -p rillroute --features reality,vision`。参阅 [VLESS 配置、指纹能力与验证范围](docs/vless.md)。

在配置中添加 `udp: true` 开启 SOCKS5 UDP，单独为允许转发的代理节点设置同名选项。详见[配置说明](docs/configuration.md)和[体积与测试报告](docs/benchmarks.md)。

```sh
cargo build --locked --release -p rillroute --no-default-features --features yaml,dns
cargo build --locked --release --workspace --all-features --target aarch64-unknown-linux-musl
```

## 使用指南

[配置与重载](docs/configuration.md) · [嵌入 API](docs/embedding.md) · [可运行的路由器示例](examples/router-embed) · [资源基线](docs/baseline.md) · [版本记录](CHANGELOG.md) · [English](README.en.md)

使用 [GNU GPL v3.0 only](LICENSE)。代码来源见 [NOTICE](NOTICE)，规则数据见 [快照清单](crates/rillroute-core/geosite/README.md)。
