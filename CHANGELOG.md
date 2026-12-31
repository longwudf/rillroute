# RillRoute 版本记录

## v0.7.2

- Linux 支持按引擎设置出站与透明回包路由标记，CLI、YAML 和嵌入接口共用配置。
- 修复 REALITY 订阅携带跳过证书验证选项时无法导入的问题，保留严格的身份认证与指纹冲突检查。

## v0.7.1

- 修复 Linux `REDIRECT` 透明代理在实机内核下获取原始目标地址失败的问题：`SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` 在内核中不会把传入的 `sockaddr_storage` 长度回写缩小为 `sockaddr_in` / `sockaddr_in6`，导致原 `len == 16 / 28` 严格相等判断误判为 `InvalidData` 并立即断开转发连接；现改为传入精确结构体长度并接受合法范围长度，补充 IPv4/IPv6 长度回归测试。

## v0.7.0

- 节点解析按订阅来源保存 DNS 策略，支持字符串、上游列表、通配符、私有 DNS 和独立自举。节点域名的解析结果仍须通过公网地址检查。
- 宿主可读取 DNS 与 Fake-IP 计数、逐监听器健康状态，在引擎 CA 作用域内执行请求，并为自定义规则、classical 规则集和国内 IP 预设注入精确 GeoIP 匹配。
- 增加 WebSocket Early Data 与 HTTPUpgrade。两者通过本地双向回环和异常响应测试。
- 无原生 64 位原子的目标使用 portable-atomic，CI 检查大端和小端 MIPS 默认配置。发布架构保持不变。
- 嵌入方升级前请检查[迁移说明](docs/migration.md)中的结构体新增字段及提供器边界。

## v0.6.1

- REALITY 与 Vision 外层 TLS 1.3 支持单次 HelloRetryRequest、cookie 和两种密钥交换组。默认双份额协商保持不变。可选节点字段 `initial-key-share` 控制首次发送的份额。
- 修正 Shadowsocks-2022 TCP 接收大数据块时误用旧版 14 位长度掩码的问题，增加 65,535 字节回归。
- 新增隔离环回[基准套件](docs/benchmarks.md)，测量六条转发路径的有效吞吐、进程 CPU、建连与首字节延迟、活动及回落 RSS。互操作和基准脚本均可使用本地校验过的对端归档。

## v0.6.0

- REALITY 与 Vision 支持 X25519MLKEM768 和 X25519 双群组协商，默认路由器构建不引入 ML-KEM。原有 REALITY 节点无需修改公钥与 short-id。
- 在隔离环境验证 Xray-core 25.6.8 和 26.12.22 的 TCP、XUDP、内层 TLS 1.3 双向直通，校验三轮大载荷及独立读写切换。
- 严格校验服务端群组和长度，拒绝非贡献性 X25519 结果。暂不支持外层 HelloRetryRequest 和会话恢复。
- AArch64 Linux musl 本地构建的默认档 ELF / XZ 为 3.408 / 1.807 MiB，全功能档为 3.640 / 1.908 MiB。OpenWrt 本地安装包未签名，请核对校验清单。

## v0.5.0

- 远端规则集异步加载，单并发更新，按来源独立退避。重载重置调度，更新后精准重评估连接。
- CLI 支持离线缓存、原子替换和手动刷新持久化。核心库提供可选宿主回调。
- 新增 systemd、procd 和非 root 容器模板，以及三种架构的 OpenWrt ipk 与 APK v3 安装包。
- 修正 Hysteria2 HTTP/3 状态码的 Huffman 解码和 SS-2022 TCP 空首包填充。新增隔离网络真实对端回归套件。
- REALITY 仅支持 X25519。要求混合密钥交换的服务端尚不兼容。安装包未签名，请在安装前核对 SHA256SUMS.txt 和设备架构。

## v0.4.0

- Hysteria2 新增 Salamander 数据报混淆，支持端口跳跃并拒绝未知类型。
- REALITY 支持 TLS 1.3 单向与双向 KeyUpdate，轮换后重置序列号并清除旧密钥。
- DNS 增加 tls:// 上游与全程超时。Linux REDIRECT 支持 IPv6 和 IPv4 映射地址。
- 控制器支持清理 DNS 与未固定的 Fake-IP 缓存、按名称刷新 HTTPS 规则集。修复嵌入配置中策略组成员变化沿多级中继传播的问题。
- AArch64 Linux musl 默认档 ELF 3.391 MiB，XZ 1.801 MiB。全功能档 ELF 3.598 MiB，XZ 1.890 MiB。

## v0.3.1

安全及稳定性维护版本（保持纯 Rust 与原有跨平台发布流程）。

- 入站：限制非透明 DIRECT 访问公网目标，校验解析后实际连接的 IP；HTTP 请求及 SOCKS5 握手校验、超时和 IPv6 回环地址规范化。透明代理/TUN 保留局域网访问能力。
- AnyTLS：有界队列、背压及流回收，关闭/淘汰会话时释放传输任务。
- WebSocket/gRPC：校验握手，修复部分写入及长度、varint 边界；控制器按实例限制连接与 Ping/Pong 超时，拒绝模糊身份令牌及非法 Host/Origin。
- DNS 与 HTTP：限制 DoH 响应体，校验 UDP DNS 来源及事务号、TCP 读取超时，拒绝部分压缩域名；严格代理 CONNECT 响应、请求头及订阅分块解析，总传输超时。
- Hysteria2/TUIC、Shadowsocks-2022、WireGuard/REALITY：严格帧长度及认证响应校验、密钥清理、QUIC 流并发与端点生命周期、临时端口重试。
- TUN 防止监听套接字错配，修正回环/TUN UDP 会话配额；未实现的 Hysteria2 obfs（含 salamander）明确拒绝，不再静默降级。
- 延迟探测拒绝私网目标；局域网自定义探测需要改为公网 HTTP(S) 目标。增强本地回归测试，基准性能仍以对应版本实际测量为准。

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
