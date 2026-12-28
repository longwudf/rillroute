# TUN 透明入站

使用 `cargo build --release --locked -p rillroute --features tun`。CLI 默认已包含 DNS。库调用方如需劫持 DNS，需同时启用 dns。以下配置只创建接口并处理交给它的流量，路由由宿主管理。

```yaml
tun:
  enable: true
  stack: smoltcp
  device: rill0
  mtu: 1500
  auto-route: false
  strict-route: false
  inet4-address: [172.19.0.1/30]
  dns-hijack: ["any:53", "tcp://any:53"]
dns:
  enhanced-mode: fake-ip
rules:
  - MATCH,DIRECT
```

`-t` 只检查配置和已编译的功能，不打开设备。默认关闭 TUN。启用后 udp 默认为 true。若全局关闭 udp，普通 UDP 转发被禁用，DNS 劫持仍由独立的 DNS 路径处理。stack 支持 smoltcp。设备名为 1 至 15 个 ASCII 字母、数字、下划线、点或短横线。MTU 为 1280 至 9000。inet4-address 需要一个 IPv4 CIDR。修改设备参数或启停设备需重启，规则和节点支持事务式重载。

## 部署边界

- Linux 使用 /dev/net/tun、IFF_TUN、IFF_NO_PI 和排他创建。需要可用的 TUN 驱动、设备权限以及对应网络命名空间中的 CAP_NET_ADMIN。配置设备地址、掩码、MTU 后拉起接口。关闭描述符会释放本实例创建的非持久设备。
- auto-route 与 strict-route 仅支持 false。请求开启时明确报告 UnsupportedOption。应用或路由器负责策略路由、防火墙和防泄漏规则。必须豁免代理自身的出站、隧道端点和引导 DNS，避免回环。建议先在独立网络命名空间内验证，确认管理连接不会进入 TUN 后再部署。不要将示例视为已启用全局流量接管。
- macOS 和 Windows 的独立 CLI 暂未内置设备后端，启动原生设备会返回 UnsupportedPlatform。宿主可用 `EngineBuilder::tun_device` 注入 `PacketDevice`。macOS 的 utun 适配器需剥离及补回 4 字节地址族头。Windows 宿主从 [Wintun 官方渠道](https://www.wintun.net/) 获取匹配架构的签名 DLL，按随包许可部署，在运行时以受信目录下的绝对路径加载 wintun.dll，打开适配器和会话，逐包收发，停止后释放会话和模块。源码包与 Windows 发行包均不含该 DLL。外部组件适用其随包许可。当前没有实测这两个宿主适配器。

## 流量处理

TCP 使用 smoltcp 的 any_ip 模式。每条连接保留原始客户端和目标端点，经过 Fake-IP 反查、TLS SNI 或 HTTP Host 嗅探再进入 FlowRoute。TCP SYN 建连等待最多 15 秒，空闲约 300 秒回收。每个引擎的 TUN 与 WireGuard 共享缓冲配额。TUN 转入 WireGuard 的 TCP 流会占用两组 TCP 收发缓冲。

UDP 直接解析和生成 IPv4、IPv6 报文，共用代理内核的有界 NAT。回包取最初请求的目标 IP 和端口作为源，保留 198.18.0.0/16 Fake-IP。any:53 和 udp://any:53 处理 UDP，tcp://any:53 处理 TCP。劫持使用内部 DNS，无需额外开启 DNS 监听器。网络层仅处理直接携带 TCP 或 UDP 的报文，不提供 ICMP、IPv6 扩展头处理或 IP 分片重组。Linux 自动配置仅设置 IPv4 地址，IPv6 路由与地址由宿主管理。

## 本地测试

```sh
cargo test --locked -p rillroute-core --no-default-features --features yaml,tun,dns --lib tun::tests
cargo test --locked -p rillroute-core --features tun --lib netstack::tests
```

Mock 设备在内存中交换完整 IP 报文。测试包含 TCP 建连、UDP 回显、DNS 劫持、Fake-IP 回包源、策略变更与无效重载回滚。Linux 原生设备测试在独立网络命名空间运行，详见 [CI](../.github/workflows/ci.yml)。设备行为参考 [Linux TUN/TAP 文档](https://docs.kernel.org/networking/tuntap.html)。
