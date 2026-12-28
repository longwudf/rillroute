# WireGuard 出站

使用 `cargo build -p rillroute --locked --release --features wireguard`。无需创建系统 VPN 设备。以下示例使用公开测试密钥，仅用于离线校验。请替换为独立生成的客户端私钥、服务端公钥和对端分配的地址。不要把实际凭据提交到仓库。

```yaml
mixed-port: 7890
udp: true
proxies:
  - name: edge
    type: wireguard
    server: wg.example.org
    port: 51820
    ip: 10.50.1.2
    ipv6: fd88::2
    private-key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
    public-key: "pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk="
    pre-shared-key: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
    reserved: [0, 0, 0]
    mtu: 1420
    udp: true
    persistent-keepalive: 25
    remote-dns-resolve: true
    dns: [10.50.1.1]
rules:
  - MATCH,edge
```

- 每个节点对应一个对端。隧道按需建立并共享。对端须将客户端隧道地址加入 AllowedIPs，并自行配置转发与回程路由。节点端点沿用公网地址保护。若配置 dialer-proxy，中继需有可用 UDP 路径。
- ip 和 ipv6 至少提供一个，填裸地址。MTU 默认 1420，范围为 576 至 9000，启用 IPv6 时最低 1280。发送超过隧道 MTU 的 UDP 数据报会返回错误。当前不分片、不重组 IP 分片。
- 三个密钥均采用标准 Base64 编码的 32 字节值。pre-shared-key 可省略。调试输出隐藏密钥。节点凭据从原始 YAML 加载，核心库的通用 JSON 配置序列化会跳过 WireGuard 参数。宿主应单独保护原始配置。
- udp 控制代理数据报，隧道自身始终通过 UDP 连接。persistent-keepalive 的单位为秒，默认 0。默认空闲且没有活动流约 180 秒后回收隧道。
- remote-dns-resolve 默认关闭。开启后，目标域名通过隧道内 DNS 的 UDP 53 端口解析，先查询可用的 IPv4，再尝试 IPv6。需配置至少一个有对应隧道地址族的 DNS IP，失败不会回退到本地解析。对端 server 自身仍需引导解析。
- reserved 为三个字节，标准节点使用全零。非零值按传输覆盖层处理，先用标准零字段认证，再写入传输头。服务端需要在认证前还原。未连接 Cloudflare WARP 服务。

## 验证与边界

实现发起方 Noise_IKpsk2 握手、mac1、Cookie Reply 认证与 mac2 重发、数据报加密和按密钥独立的 64 位防重放位图。握手时间戳在本进程内严格递增，重启后依赖系统时钟。120 秒触发重新握手，旧密钥最多使用至生成后 180 秒。只在 AEAD 验证成功后更新接收窗口。实现范围为单对端出站，不提供多对端 VPN 服务端或入站漫游管理。协议实现未经独立安全审计。

```sh
cargo test --locked -p rillroute-core --no-default-features --features wireguard --lib
cargo test --locked -p rillroute-core --all-features --test configuration
```

独立互操作测试见 [CI 的 Kernel WireGuard 步骤](../.github/workflows/ci.yml)。Linux 需有内核 WireGuard、iproute2、wireguard-tools 和建立隔离网络命名空间的权限。每个用例创建独立命名空间，地址 192.31.196.1/32 仅绑定在该命名空间的 lo，没有公网路由。不要在宿主网络直接运行这些特权用例。测试密钥固定且公开。

- kernel_peer 使用 Linux 内核对端、PSK 和 IPv4/IPv6 TCP、UDP 回显，观察独立保活包并等待第二次握手确认，再在原有连接上继续收发。
- kernel_peer_tun 通过 Mock TUN、Fake-IP 和策略路由进入隧道，测试隧道内 DNS、TCP 与 UDP 回包、重载和精准断连。
- mac1 固定向量、非零 reserved、Cookie Reply、mac2、时间回退、计数乱序和重放由单元测试覆盖。未对内核施加负载来触发 Cookie Reply。

参考 [WireGuard 协议说明](https://www.wireguard.com/protocol/) 和 [RFC 6479](https://www.rfc-editor.org/rfc/rfc6479)。
