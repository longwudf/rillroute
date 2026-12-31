# VLESS 客户端

## 构建与校验

`reality` 和 `vision` 是独立开关，默认关闭。CLI 默认包含 YAML 与 UDP。命令行与库的 Feature 名称相同。关闭功能时加载需要该功能的配置会报告 FeatureDisabled，避免退回普通 VLESS。

```sh
cargo build --release --locked -p rillroute --features reality,vision
./target/release/rillroute -t -f config.yaml
```

下例仅供离线校验。请用服务端提供的节点域名、UUID、SNI、X25519 公钥与 short-id 替换示例值。客户端不需要服务端私钥。

```yaml
mixed-port: 7890
udp: true
proxies:
  - name: edge
    type: vless
    server: edge.example
    port: 443
    uuid: 99999999-0000-4000-8000-000000000002
    network: tcp
    tls: true
    servername: origin.example
    client-fingerprint: chrome
    reality-opts:
      public-key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
      short-id: "ab12"
    flow: xtls-rprx-vision
    udp: true
rules:
  - MATCH,edge
```

|组合|设置|UDP 数据报|
|---|---|---|
|普通 VLESS|省略 reality-opts 和 flow|VLESS 命令 2，双字节长度|
|REALITY|仅配置 reality-opts|VLESS 命令 2，双字节长度|
|Vision + TLS|配置 flow 与 tls，省略 reality-opts|命令 3，单会话 XUDP|
|Vision + REALITY|同时配置 reality-opts 与 flow|命令 3，单会话 XUDP|

- 外层使用 TCP 和 TLS 1.3。网络可填 tcp 或 raw。功能不覆盖 WebSocket、gRPC、HTTP/2 或 XHTTP。配置 REALITY 时可省略 tls，显式关闭会校验失败。
- server 是拨号地址，servername 指定 ClientHello SNI。未填 servername 时使用节点域名。节点使用 IP 地址时需要单独提供有效 SNI 域名。
- public-key 推荐用无填充 Base64URL 表示 32 字节 X25519 公钥。short-id 用引号保留前导零，可省略或使用 0 至 16 位偶数长度十六进制字符串。
- REALITY 使用 X25519 共享秘密和 HKDF-SHA256 派生认证密钥，AES-256-GCM 保护含时间与短 ID 的 SessionId。校验 Ed25519 临时证书的 HMAC-SHA512、CertificateVerify 和 Finished。此模式拒绝另外配置证书指纹，忽略订阅中的跳过证书校验选项。客户端时钟应与服务端同步。
- 普通 TLS 上的 Vision 沿用内置及宿主注入的根证书集合或节点证书固定策略。识别内层 TLS 记录并按块填充，收到完整协商信息后才允许进入直通。上下行独立切换，外层缓存先发送完毕，保留内层 TLS 加密。非 TLS 1.3 流量保持外层加密。
- UDP 需要编译 udp，并同时开启入口与节点的 udp 选项。Vision 使用每个 NAT 目标独立的 XUDP 会话，服务端需支持对应的 Mux 数据报格式。当前不合并不同目标到同一 TCP 连接。

## ClientHello 能力边界

client-fingerprint 在以上 REALITY 或 Vision 路径上控制一组有限模板，默认 chrome。edge 共用 chrome 模板，ios 共用 safari 模板，另有 firefox。random 和 randomized 每次握手从三套模板中选一套。主要区别是密码套件排序、GREASE 与部分扩展。ALPN 由节点 alpn 配置决定。普通 VLESS 继续使用原有传输层。

该实现没有完整 uTLS、浏览器版本级扩展排列或浏览器行为模拟。无法保证 JA3 或 JA4 与特定浏览器相同。外层实现 X25519 与 X25519MLKEM768 两种 TLS 1.3 完整握手，支持握手后的 KeyUpdate。收到更新请求时，用旧写密钥发送确认，再轮换写密钥。读写方向独立重置序列号并清除旧密钥。Vision 切换直通后，内层 TLS 由通信双方处理。外层不支持会话恢复。请勿把 client-fingerprint 与用于证书固定的 fingerprint 混用。

## 双群组协商与直通

启用 reality 或 vision 才会编译 ML-KEM。Chrome、Edge、Firefox、Safari、iOS 模板默认均先提供 X25519MLKEM768（0x11ec），再提供 X25519（0x001d）。同一 ClientHello 中的两个份额复用该次连接的临时 X25519 公钥。混合份额包含 1184 字节 ML-KEM 封装公钥和 32 字节 X25519 公钥。REALITY 认证仍使用配置中的静态 X25519 公钥，无需修改 YAML。

RillRoute 在 REALITY 模块禁止 unsafe 代码。密钥交换复用纯 Rust 的 ml-kem 0.2.3，启用 zeroize。解封装私钥由库自身的析构实现清理，客户端用 Zeroizing 管理共享秘密。第三方库内部包含 unsafe 实现，未对整个依赖树作无 unsafe 承诺。

服务端选择混合组时，客户端验证 1088 字节密文和 32 字节 X25519 公钥，将 ML-KEM 共享秘密放在 X25519 共享秘密之前送入 TLS 密钥派生。选择传统组时只使用 X25519。未知组、错误长度、非贡献性 X25519 结果会被拒绝。ML-KEM 对篡改密文执行隐式拒绝，后续 TLS 认证失败即终止连接。

## TLS 1.3 HelloRetryRequest

v0.6.1 支持一次重试。[RFC 8446 §4.2.8](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8) 要求拒绝已发送过的份额。因此默认双份额模式允许仅带 cookie 的重试。需要让对端选择另一组时，可在 VLESS 节点设置 `initial-key-share: x25519` 或 `initial-key-share: x25519mlkem768`。两种配置都声明支持两个组，首次只发送指定份额。省略此项保留双份额一次协商。

客户端保留 random、REALITY SessionId 和临时 X25519 密钥。第二次请求只发送新选中的份额，若仅请求 cookie 则保持原份额。cookie 原文限制为 1 至 4096 字节。握手摘要按密码套件使用 SHA-256 或 SHA-384，将首个 ClientHello 替换为 message_hash 后再加入重试消息与第二个 ClientHello。重复重试、会话标识不符、群组或套件变化均拒绝。离线受控端点验证了两组各自带或不带 cookie 以及双份额仅 cookie 的完整握手和双向数据。真实对端的常规协商没有触发 HRR。

## Vision 直通的取舍

确认双向切换后，用户态直接转发内层 TLS 记录，省去外层记录的重复加解密。仍有用户态缓冲复制。暂不引入 Linux `splice(2)`，以保持跨平台的安全 Rust 实现，避免额外管道描述符、半关闭和取消状态管理。

隔离环境中，Xray-core 25.6.8 使用 0x001d，26.12.22 使用 0x11ec，均完成 Vision 内层 TLS 1.3 双向直通。切换后直接传递内层 TLS 字节，不再套用外层记录和 Vision 填充。这是用户态数据路径切换，不承诺 Linux splice 系统调用或零拷贝。参阅[互操作条件](interop.md)。

## 离线回归

```sh
cargo test --locked -p rillroute-core --all-features --test configuration --test vless
cargo test --locked -p rillroute-core --all-features --lib
```

本地端点在环回 TCP 上独立解析 ClientHello 并解密 SessionId，检查时间、短 ID 和 SNI。测试端实时构造带认证签名的临时证书，使用 rustls 服务端核对 TLS 握手。反例篡改证书 HMAC，客户端必须拒绝。Vision 端点运行真实内层 TLS 1.3，验证拆分帧、双向直通和应用数据。UDP 端点按两种线格式读取连续请求并返回不同负载。所有证书和密钥仅供公开测试使用。

测试范围限本地受控端点。未连接公网节点或第三方生产服务端。自定义握手与记录层未经独立安全审计。

协议实现参考 [VLESS 出站](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/outbound/outbound.go) 和 [XUDP 数据报](https://github.com/XTLS/Xray-core/blob/main/common/xudp/xudp.go)。代码来源见 [NOTICE](../NOTICE)。
