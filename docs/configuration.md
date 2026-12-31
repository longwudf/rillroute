# 配置与热重载

`rillroute -t -f config.yaml` 离线校验主文件、节点构造、引用、平台能力及本地规则文件。成功返回 0。端口是否可绑定、远程数据是否可用仅在启动或重载时检查。主文件和单个本地规则文件上限各 2 MiB。省略 -f 时读取 -d 指定目录下的 config.yaml，默认目录为当前目录。指定 -f 后其相对路径以工作目录为准。-d 下可放 ca-certificates.crt，重启后加载。

## 支持范围

主配置采用 Clash YAML 子集。未识别的顶层字段会报错，部分协议扩展字段沿用订阅解析语义。节点最多 512 个，策略组 128 个，规则 10,000 条，规则集 32 个。策略组引用路径上限为 8 层，包含末端节点。

- mixed-port、port、socks-port、redir-port 分别配置混合、HTTP、SOCKS5 和 Linux IPv4/IPv6 透明 TCP 入口。0 表示关闭。bind-address 使用 IP 或 *。allow-lan 默认关闭。authentication 为 user:password 字符串列表。请限制配置文件读取权限。
- mode 支持 rule、global 和 direct。规则按声明顺序匹配，未命中时直连。global 默认选择首个策略组，未配置组时使用 DIRECT。建议明确设置 MATCH。log-level 可用 debug、info、warning、error、silent，当前仅保存该设置，诊断错误由 CLI 输出。
- proxies 支持 socks5、http、ss、trojan、vmess、vless、anytls、hysteria2、tuic、wireguard。内置 DIRECT、REJECT、REJECT-DROP。dialer-proxy 引用已声明的节点。节点地址沿用公网保护，私有 IP 字面量会被拒绝。QUIC 出站可承载 TCP 和 UDP。
- proxy-groups 支持 select、url-test、fallback、load-balance。测速和订阅地址会产生外部网络请求。rules 支持域名、IP 网段、端口、GeoSite、GEOIP、RULE-SET、MATCH 等。未注入宿主匹配器时，GEOIP 使用内置的 PRIVATE、LAN、TELEGRAM 和精简 CN IPv4 范围。
- rule-providers 使用 file + path 或 http + HTTPS URL，支持 domain、ipcidr、classical 的文本或 YAML payload。文件相对主配置解析。远程规则集按整小时异步更新。首次下载前没有命中的规则会继续向后匹配，请设置安全的兜底策略。外部二进制 MRS 提供器尚未接入。内置 GeoSite 从核心库中的快照按需解码。
- dns.enable 控制 DNS 监听，dns.listen 为 IP:端口。enhanced-mode 支持 fake-ip 与 redir-host。Fake-IP 地址池为 198.18.0.0/16，透明部署需配合 Linux REDIRECT 或 TPROXY 和宿主转发规则。nameserver、fallback 使用 IP、udp://、tcp://、tls:// 或 https:// 地址。nameserver-policy 支持字符串与列表。主配置的局域网 DNS 服务使用每个模式的首个上游，节点解析按列表尝试。默认引导解析为 1.1.1.1:53，可通过 EngineBuilder 修改。主机名解析失败时可能调用系统解析器。ipv6 影响 DNS AAAA 过滤。hosts 支持单个 IP 值。sniffer 的 enable、override-destination、skip-domain 作用于透明入站。

## 外部控制

声明 external-controller 后启用 HTTP 服务。推荐绑定 127.0.0.1，配置独立随机 secret，并在请求中使用 Authorization: Bearer 密钥。非回环监听要求 secret。控制器不提供传输加密，请勿暴露于公网。未配置 secret 时同机进程可直接访问。

|方法|路径|用途|
|---|---|---|
|GET|/version、/health|版本及监听器健康|
|GET|/configs、/rules、/providers/rules|运行摘要|
|PUT|/providers/rules/{name}|刷新 HTTPS 规则集并通知缓存宿主|
|POST|/cache/fakeip/flush|清理 DNS 与未固定的 Fake-IP 缓存|
|GET|/proxies、/proxies/{name}、/proxies/{name}/delay?url=…|节点、策略组与延迟|
|PUT|/proxies/{name}|请求体示例 `{"name":"DIRECT"}`|
|PATCH|/configs|仅修改内存中的模式，例 `{"mode":"rule"}`|
|PUT|/configs|空请求体或 `{}`，重新读取启动文件|
|GET、DELETE|/connections|查看、清空活动连接|
|DELETE|/connections/{id}|断开单条连接|

重载会先准备配置、出站、规则及新增监听器。准备失败时保留旧状态。相同端口上更换监听协议会产生绑定冲突，需另选端口或重启。对同一出口改名会触发连接重评估。

## UDP 和透明代理

```yaml
mixed-port: 7890
udp: true
udp-timeout: 60
udp-max-sessions: 64
rules:
  - MATCH,DIRECT
```

SOCKS5 的 TCP 控制连接决定关联寿命。客户端需保持控制连接，并从同一 IP 和端口发送数据报。支持 SOCKS5 未分片帧。配置节点也需要设置 `udp: true`。DIRECT、SOCKS5、Shadowsocks、Trojan、VMess、VLESS、Hysteria2 和 TUIC v5 支持转发。TUIC 可选 `udp-relay-mode: native` 或 `quic`。REJECT、缺少 UDP 能力的节点和不支持的链路会记录错误。QUIC UDP 不接受 dialer-proxy。其他链式配置请确保中继声明 UDP 能力。

内存档位将全局会话限制为 64、128 或 256。udp-max-sessions 可进一步收紧，范围 1 到 256。单源 IP 上限为全局的一半，至少 1 条。空闲超时范围 1 到 3600 秒。队列每会话至多 4 包，另有共享字节配额。4 KiB 缓冲池至多保留 16 块，大包使用后释放。Fake-IP 作为客户端原始目标保存在会话里，分流与拨号使用反查域名，回复使用原始地址和端口。

可选 [WireGuard 出站](wireguard.md) 支持 IP 双栈与远端域名解析。可选 [TUN](tun.md) 在 Linux 上创建独立设备，宿主配置路由。TUN 参数变化需要重启，其他节点及策略变更可热重载。

Linux 下启用 `tproxy` 并配置 `tproxy-port` 可同时监听 TCP 和 UDP。此时 udp 默认开启，显式禁用会校验失败。bind-address 按 IPv4 或 IPv6 指定，非回环绑定还需 allow-lan。redir-port 使用独立端口。宿主负责透明套接字权限、流量标记、策略路由和防火墙，需排除代理自身出站。TCP 支持 TLS SNI 与 HTTP Host 嗅探，UDP 支持 Fake-IP 反查。

## 控制器实时订阅

```yaml
external-controller: 127.0.0.1:9090
secret: "replace-with-a-long-random-secret"
external-controller-cors:
  allow-origins: ["https://panel.example"]
  allow-private-network: true
```

请替换示例密钥与来源。跨域时只允许精确列出的来源，并要求配置密钥。没有密钥时仅接受本机同源浏览器请求。开启私网访问后，允许来源的 OPTIONS 预检请求携带 `Access-Control-Request-Private-Network: true` 时，控制器返回对应许可。浏览器的混合内容限制仍然适用。建议使用可信 HTTPS 反向代理和 WSS，避免在访问日志记录 URL 密钥。

启用 controller-ws 后通过 HTTP/1.1 Upgrade 订阅，使用 Bearer 或 WebSocket 查询参数 token。控制器限制 8 条并发订阅，请求头与请求体分别有 15 秒读取期限。

|路径|内容|
|---|---|
|/traffic|每秒采样上、下行字节速率|
|/memory|inuse 为进程驻留字节数，Linux 读取 RSS，Windows 读取工作集。oslimit 为 Linux cgroup v2 可读的限制。不可用时返回 0|
|/connections?interval=1000|与 REST 共用连接快照，间隔单位毫秒，限制 100 到 60000|
|/logs?level=info|文本 JSON 事件，级别支持 debug、info、warning、error、silent|

## VLESS 扩展

`reality-opts`、`flow` 与 `client-fingerprint` 的适用组合、构建方法和受控测试见 [VLESS 客户端](vless.md)。

## v0.4.0 协议和运维

- Hysteria2 节点可设置 `obfs: salamander` 和非空的 `obfs-password`，两端密码须一致。支持端口跳跃。每个包增加 8 字节随机盐。未知类型会报错。
- DoT 示例为 `nameserver: ['tls://dns.example.org', 'tls://1.1.1.1:853', 'tls://[2606:4700:4700::1111]:853']`。默认端口 853。直连仅允许公网地址，按域名发送 SNI 并验证证书，IP 上游须有匹配的 IP 证书。每次请求共用 8 秒时限。
- Linux 的 `redir-port` 根据套接字地址族查询原始目的地址，IPv4 映射地址按 IPv4 处理。接收 IPv6 时需绑定 IPv6 地址并配置相应转发规则。
- 控制器沿用现有鉴权。`POST /cache/fakeip/flush` 需要 dns 功能，返回 `cache`、`fakeip` 及总数 `flushed`。活跃连接固定的映射保留。
- `PUT /providers/rules/{name}` 接受 URL 编码的已配置规则集名称。仅刷新 HTTPS 来源，下载限时 15 秒，成功后重评估连接并返回 `closed`。并发重载导致快照变化时应重新请求。
- Rust 嵌入配置的 `dialer_proxy` 可引用由具体节点组成的单选策略组。组成员切换会沿中继链传播。此用法不扩展 YAML 的中继范围。

## 规则集调度与离线缓存

~~~yaml
rule-providers:
  domains:
    type: http
    behavior: domain
    url: https://rules.example.org/domains.yaml
    interval: 21600
rules:
  - RULE-SET,domains,REJECT
  - MATCH,DIRECT
~~~

将示例地址换成可信 HTTPS 来源。YAML 的 interval 单位为秒，向下折算为整小时，限制为 1 至 168 小时，默认 24 小时。Rust 配置使用 interval_hours。引擎启动和配置重载后立即检查，此后每轮结束等待 60 秒。按配置顺序单并发刷新，失败后按 60、120、240 秒递增，最高为刷新间隔。调度时间受下载时长影响。失败保留当前快照，重载取消先前的后台计划，关停终止调度。只有快照仍有效且规则解析成功时才发布并重评估连接。

CLI 在 -d DIR 指定的 providers 子目录按名称、URL 和行为的 SHA-256 索引文件。规则正文上限 2 MiB，另有 40 字节时间戳和 SHA-256 校验头。同目录临时文件同步后以 rename 替换旧文件。坏文件、过期缓存和未来时间戳会被忽略。请将目录限制为运行账户独占。换源后无用的旧文件可在停机时清理。写入失败记入日志，不回滚已生效的内存规则。缓存不提供来源签名。

嵌入方可在启动或重载前填充 local_providers 与 updated_at，使用 EngineBuilder::provider_cache 注册 host::ProviderCache。回调在阻塞工作线程执行，核心库不会自行写入磁盘。

## 订阅来源与节点解析

~~~yaml
dns:
  nameserver-policy:
    '+.edge.example':
      - tcp://dns.example:8080
      - udp://192.168.1.1:53
    'one.edge.example': https://resolver.example/dns-query
~~~

订阅中的策略只用于本来源节点的 server。精确域名优先，其次选择最长匹配模式。`+.` 包含域名本身及其子域，`*.` 匹配一层。支持裸 IP、IP:端口、UDP、TCP、DoT（tls://，默认 853）和 DoH。IPv6 加端口使用方括号。上游主机名只向引擎指定的引导 DNS 查询，避免递归。单次交换限时 8 秒，策略总预算 12 秒。未命中或失败后使用宿主默认解析路径。节点字面 IP 不查策略。

只导入可信订阅，来源 DNS 可以访问内网解析器。私有 CA 需由宿主配置。独立 CLI 主配置仍限制全局 DoT 公网地址。主配置支持内联 proxy-providers 的 payload 与策略组 use 列表。远程节点提供器由嵌入 API 展开，详见[宿主接口](embedding.md)。

## WebSocket 首包与 HTTPUpgrade

在 VLESS、VMess、Trojan 中设置 `network: ws`。以下两种路径均可用，查询参数 ed 优先，其他参数保留。

~~~yaml
ws-opts:
  path: /tunnel?ed=2048
  max-early-data: 2048
  early-data-header-name: Sec-WebSocket-Protocol
~~~

默认关闭，最大 8192 字节。首包前缀按无填充 Base64URL 写入升级头，剩余字节通过带掩码的二进制帧发送。请启用 TLS，并避免在服务端记录含认证信息的请求头。此功能与 TLS 0-RTT 分开。

设置 `network: httpupgrade`，可用 `http-upgrade-opts: {path: /tunnel, host: edge.example}`。客户端确认 HTTP/1.1 101、Connection 和 Upgrade 响应头后转为裸流。此模式不接受非零 ed，普通 WS 还会校验 Sec-WebSocket-Accept。

## Linux 透明代理防环路

顶层 `routing-mark: 354` 或命令行 `--routing-mark 354` 指定 1 至 4294967295，默认关闭。命令行优先，修改生效值须重启。Linux 需要设置 SO_MARK 的权限。请在本机 OUTPUT 劫持规则之前放行同一标记，避免出站 TCP、UDP、DNS、QUIC 和透明回包再次进入代理。此配置不会安装防火墙规则。

REALITY 节点会忽略订阅中的 `skip-cert-verify`，继续执行公钥与 short-id 认证，不允许叠加手动证书指纹。普通 TLS 的验证策略不变。
