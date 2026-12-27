# 资源基线
源版本见 NOTICE，使用 Rust 1.96.0、原依赖锁和 release 配置。目标 aarch64-unknown-linux-musl，XZ 单线程 preset 6。

|版本|ELF 字节|XZ 字节|
|---|---:|---:|
|1.0.4|3595392|1900304|
|1.0.3|3591920|1899332|
|RillRoute 完整构建上限|3670016|1992294|

Windows GNU 上原版 1.0.4 的 14 项测试覆盖 DNS、规则、GeoSite、遥测、管理界面、认证及健康检查。宿主管理界面和原认证仅留在下游。
真机 RSS 需在同一设备上分别采集启动 60 秒后、100 节点和 20 并发时的 VmRSS、VmHWM，记录配置与固件。5–15 MiB 为常规负载目标。

## v0.1.0 本地验证

Rust 1.96.0，宿主 x86_64-pc-windows-gnu。全部六个 CLI 开关开启，保留 QUIC、Linux REDIRECT、DNS、13 份 GeoSite、YAML 及 REST。包含订阅数据解析、定时刷新和智能选优。路由器专属界面和宿主上报实现由下游提供。

```sh
cargo build --locked --release --workspace --all-features --target aarch64-unknown-linux-musl
xz -T1 -6 -k target/aarch64-unknown-linux-musl/release/rillroute
```

|指标|实测|距上限剩余字节|
|---|---:|---:|
|ELF|3,388,136 B|281,880|
|XZ|1,817,948 B|174,346|

本地压缩使用 Python lzma 的 XZ 单线程 preset 6。解析 ELF64 程序头、动态表，确认架构为 AArch64，无 PT_INTERP 或 DT_NEEDED。压缩包回读与原始 ELF 字节一致。CI 使用 readelf 和 xz 执行门禁。

Windows GNU Release 加载 configs/example.yaml，在本机启动 Mixed、DNS 和 REST，无外部连接、无订阅，按 10 秒间隔读取工作集。第 60 秒为 6,860,800 B，峰值为 6,905,856 B。这里的工作集包含共享页，和 Linux 路由器 VmRSS 分开记录。

本地测试使用受控的 DNS、HTTP CONNECT 和 SOCKS5 TCP 端点验证 100 次重载和出口切换。全部协议节点执行离线构建检查。尚需真实协议服务端、Linux 透明转发环境和路由器长期负载验证。
