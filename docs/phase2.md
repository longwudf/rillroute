# RillRoute v0.2.0 验收报告

**AArch64 Linux musl 全功能 ELF 为 3.340 MiB，XZ 为 1.779 MiB。** 相比 v0.1.0，分别增加 113,752 和 47,736 字节。距离 3.8 MiB 与 2.0 MiB 上限还剩 482,700 和 231,468 字节。产物对应源码提交 `1726060`，后续提交仅包含文档和 CI。

## 体积曲线

Rust 1.96.0，GNU Windows 构建机，目标 `aarch64-unknown-linux-musl`。各节点以独立 Git 快照构建当时全部功能。下表单位为字节，增量相对上一行。P2.2 按协议族合并计量，同一提交内的协议没有单独估算。

|阶段|提交|ELF|增量|XZ|增量|
|---|---|---:|---:|---:|---:|
|v0.1.0|`e3b9b7c`|3,388,136|+0|1,817,948|+0|
|P2.0 控制器与版本|`09a7c52`|3,392,200|+4,064|1,819,788|+1,840|
|P2.1 UDP 会话与 DIRECT|`620c2e3`|3,422,456|+30,256|1,832,484|+12,696|
|P2.2 SOCKS5、拒绝与链路|`b897e94`|3,429,016|+6,560|1,835,704|+3,220|
|P2.2 Shadowsocks|`8966fdb`|3,443,272|+14,256|1,841,420|+5,716|
|P2.2 Trojan、VMess、VLESS|`addcf52`|3,450,440|+7,168|1,844,152|+2,732|
|P2.2 Hysteria2、TUIC|`6a83420`|3,480,024|+29,584|1,856,316|+12,164|
|P2.3 TPROXY|`28da57d`|3,488,216|+8,192|1,860,360|+4,044|
|P2.4 WebSocket|`38c0840`|3,501,088|+12,872|1,865,936|+5,576|
|验收修订|`1726060`|3,501,888|+800|1,865,684|-252|

```sh
cargo build --locked --release --workspace --all-features --target aarch64-unknown-linux-musl
bin=target/aarch64-unknown-linux-musl/release/rillroute
readelf -hW -lW -dW "$bin"
xz -T1 -6 -c "$bin" > rillroute.xz
cargo tree --locked --workspace --all-features --target aarch64-unknown-linux-musl -e normal,build
```

使用 XZ Utils 5.8.5 对各阶段 ELF 复压并解压比对。最终 ELF64 为 AArch64 EXEC，未发现 PT_INTERP、DT_NEEDED 或动态节。目标依赖树未发现 OpenSSL、ring、aws-lc、native-tls 或 C 压缩后端。cc 是 blake3 的构建依赖，blake3 启用 pure。Linux 通过 libc 和 socket2 调用操作系统接口，静态 musl 是目标运行时。测试用的独立 QUIC 回显程序未链接到交付产物。

## 自动化检查

在 x86_64-pc-windows-gnu 上分别执行 `cargo check`、`cargo clippy`、`cargo test`。均带 `--workspace --locked --all-targets` 和表中选项，Clippy 追加 `-- -D warnings`。

|选项|检查|Clippy|通过测试数|
|---|---|---|---:|
|--all-features|通过|通过|37|
|--no-default-features|通过|通过|5|
|--no-default-features --features yaml,dns|通过|通过|16|
|--no-default-features --features yaml,udp|通过|通过|19|

- 另行运行需外部本地夹具的 quic_echo，通过。cargo fmt 和 rillroute-core 全功能 cargo package 打包验证通过。
- AArch64 musl 对上述四组及仅 yaml,tproxy 运行全目标 Clippy，均通过。未在 ARM 真机执行。
- x86_64 Linux musl 在 WSL2 独立网络命名空间执行 39 项，全部通过。包括额外的透明套接字和 Fake-IP 用例，不重复计入独立 QUIC 测试。跨编译测试使用临时路径映射定位 CLI。
- Windows 报 UnsupportedPlatform，Linux 仅 yaml,udp 报 FeatureDisabled。两者对 tproxy-port 的校验和启动都返回 1。macOS 与 GitHub Actions 已配置，未在本次环境执行。

## UDP 验证范围

|出站|实测方式|边界|
|---|---|---|
|DIRECT|Mixed 经 SOCKS5 UDP ASSOCIATE 到本地 Echo 与 DNS，验证双向负载、地址及 48,000 字节大包|未依赖公网|
|REJECT、REJECT-DROP|错误类型测试，REJECT 另经控制器日志验证|拒绝策略无转发流量|
|SOCKS5|受控 TCP 关联、UDP 中继和独立 Echo 双向收发|包含 DIRECT 中继链路|
|Shadowsocks|AEAD 与 SS-2022 各测 AES-128、AES-256、ChaCha20，真实 UDP 双向收发，校验篡改及 2022 重放|两端复用本项目编解码器，未验证第三方服务端|
|Trojan、VLESS|本地 TLS 受控端点收发，验证握手与帧|端点为测试实现|
|VMess|本地 AEAD 端点双向收发，检查连续数据报边界|测试端复用部分密钥派生逻辑|
|Hysteria2|独立 aioquic 1.10.0 端点返回受控 HTTP/3 认证响应，回显 QUIC DATAGRAM|未验证正式服务端密码认证和目标转发|
|TUIC v5|同一类独立端点分别回显 Native 数据报和 QUIC 单向流|未验证服务端令牌认证和目标转发|

QUIC 三种模式均在同一连接上创建两个会话，分别收发 3,200 字节和短消息，逆序读取。分片乱序、重复及截断由单测覆盖。QPACK、RFC 9001 向量和套件往返属于编解码与标准向量验证。QUIC 的 dialer-proxy 返回 Unsupported。非 UDP 节点不会自动直连。

## 会话、透明代理和内存

- 500 次短会话，每 20 次检查会话表及连接快照归零。1 秒测试超时验证空闲回收。另以 4 条全局配额保留 2 条同源会话，向 500 个目标端口发送数据报，验证单源上限与拒绝计数。
- 不变配置保留 ID。策略切换和更改规则的重载均仅回收受影响会话，另一路 DIRECT 保留原 ID 并持续收发。
- SOCKS5 和 Linux TPROXY 均通过本地 DNS 获取 198.18.0.0/16 映射，按域名分流，检查回复负载和原始 Fake-IP、端口。透明测试为隔离命名空间增加本地路由。双栈套接字测试覆盖 TCP 本地地址、UDP 原始目标辅助数据和回包源地址。未在路由器安装防火墙规则，未做物理网关转发验证。
- 常规缓冲块 4 KiB，共享池至多 16 块。测试验证 65,000 字节大包不入池、配额耗尽时拒绝及释放后归还。单会话发送队列另限 4 包。

Windows x86_64 GNU 全功能 Release 另跑 1,500 次本机 SOCKS5 短会话。每第 25 包为 48,000 字节，其余为 1,234 字节。每 250 次采样前等待 200 毫秒并检查 REST 活动连接为空。总上行和下行各 4,656,960 字节。

|已完成|工作集字节|峰值字节|私有提交字节|句柄|
|---:|---:|---:|---:|---:|
|0|7,065,600|7,065,600|1,208,320|82|
|250|7,188,480|7,311,360|1,232,896|82|
|500|7,192,576|7,311,360|1,241,088|82|
|750|7,208,960|7,335,936|1,249,280|82|
|1,000|7,208,960|7,335,936|1,249,280|82|
|1,250|7,335,936|7,335,936|1,400,832|82|
|1,500|7,213,056|7,340,032|1,253,376|82|

测试期间未发现会话和句柄累积。有限采样不能证明所有长期负载都无泄漏，Windows 工作集也不能替代路由器 RSS。

## 控制器

- 请求头和请求体各有 15 秒期限。测试覆盖版本探测、跨域名单与 PNA 预检。无密钥时跨域浏览器请求不放行。
- 真实 HTTP Upgrade 和帧读写覆盖 Bearer、URL 编码 token、错误凭据 401、Ping/Pong、Close。通过 `RILLROUTE_LONG_WS=1` 验证跨过 20 秒仍持续推送，控制器测试组耗时 22.27 秒。
- 实测 /traffic 上下行速率、/memory 数值、/logs 级别过滤及 UDP 拒绝事件、/connections 连续快照。REST 与 WebSocket 同时检查 TCP 和 UDP 的 id、metadata、upload、download、start、chains、rule、rulePayload，以及 network、type、sourceIP、sourcePort、destinationIP、destinationPort、host。端口为字符串，时间使用 UTC RFC3339。
- 未启动 Zashboard、Metacubexd、Yacd 或 Chrome 做界面联调。浏览器私网权限和混合内容策略仍需部署环境验证。

## 源码比较

分别读取 RustClash `e7b3923` 和 ZTEClash `2115e41`，src 目录有 14 个文件存在差异。前者含独立认证及 OpenWrt 宿主逻辑，后者在 DNS、策略组、分流、连接复核和设备接入上有额外修改。两个版本的 QUIC 适配和协议文件一致。本次引入共用的纯 Rust QUIC 套件修复、向量测试和 HTTP/3 认证改动。来源见 NOTICE。原参考工作区未修改。
