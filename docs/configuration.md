# 配置与热重载

`rillroute -t -f config.yaml` 离线校验主文件、节点构造、引用、平台能力及本地规则文件。成功返回 0。端口是否可绑定、远程数据是否可用仅在启动或重载时检查。主文件和单个本地规则文件上限各 2 MiB。省略 -f 时读取 -d 指定目录下的 config.yaml，默认目录为当前目录。指定 -f 后其相对路径以工作目录为准。-d 下可放 ca-certificates.crt，重启后加载。

## 支持范围

主配置采用 Clash YAML 子集。未识别的顶层字段会报错，部分协议扩展字段沿用订阅解析语义。节点最多 512 个，策略组 128 个，规则 10,000 条，规则集 32 个。策略组引用路径上限为 8 层，包含末端节点。

- mixed-port、port、socks-port、redir-port 分别配置混合、HTTP、SOCKS5 和 Linux IPv4 透明 TCP 入口。0 表示关闭。bind-address 使用 IP 或 *。allow-lan 默认关闭。authentication 为 user:password 字符串列表。请限制配置文件读取权限。
- mode 支持 rule、global 和 direct。规则按声明顺序匹配，未命中时直连。global 默认选择首个策略组，未配置组时使用 DIRECT。建议明确设置 MATCH。log-level 可用 debug、info、warning、error、silent，当前仅保存该设置，诊断错误由 CLI 输出。
- proxies 支持 socks5、http、ss、trojan、vmess、vless、anytls、hysteria2、tuic。内置 DIRECT、REJECT、REJECT-DROP。dialer-proxy 引用已声明的节点。节点地址沿用公网保护，私有 IP 字面量会被拒绝。启用 QUIC 出站时，应用数据仍为 TCP 流。
- proxy-groups 支持 select、url-test、fallback、load-balance。测速和订阅地址会产生外部网络请求。rules 支持域名、IP 网段、端口、GeoSite、GEOIP、RULE-SET、MATCH 等。GEOIP 仅含内置的 PRIVATE、LAN、TELEGRAM 和精简 CN IPv4 范围。
- rule-providers 使用 file + path 或 http + HTTPS URL，支持 domain、ipcidr、classical 的文本或 YAML payload。文件相对主配置解析。远程规则集启动时加载，失败会阻止发布候选配置，更新间隔按整小时处理。外部二进制 MRS 提供器尚未接入。内置 GeoSite 从核心库中的快照按需解码。
- dns.enable 控制 DNS 监听，dns.listen 为 IP:端口。enhanced-mode 支持 fake-ip 与 redir-host。Fake-IP 地址池为 198.18.0.0/16，需配合 Linux REDIRECT 和宿主转发规则。nameserver、fallback 使用 IP、udp://、tcp:// 或 https:// 地址。nameserver-policy 每个匹配模式指定一个字符串上游。默认引导解析为 1.1.1.1:53，可通过 EngineBuilder 修改。主机名解析失败时可能调用系统解析器。ipv6 影响 DNS AAAA 过滤。hosts 支持单个 IP 值。sniffer 的 enable、override-destination、skip-domain 作用于透明入站。

## 外部控制

声明 external-controller 后启用 HTTP 服务。推荐绑定 127.0.0.1，配置独立随机 secret，并在请求中使用 Authorization: Bearer 密钥。非回环监听要求 secret。控制器不提供传输加密，请勿暴露于公网。未配置 secret 时同机进程可直接访问。

|方法|路径|用途|
|---|---|---|
|GET|/version、/health|版本及监听器健康|
|GET|/configs、/rules、/providers/rules|运行摘要|
|GET|/proxies、/proxies/{name}、/proxies/{name}/delay?url=…|节点、策略组与延迟|
|PUT|/proxies/{name}|请求体示例 `{"name":"DIRECT"}`|
|PATCH|/configs|仅修改内存中的模式，例 `{"mode":"rule"}`|
|PUT|/configs|空请求体或 `{}`，重新读取启动文件|
|GET、DELETE|/connections|查看、清空活动连接|
|DELETE|/connections/{id}|断开单条连接|

重载会先准备配置、出站、规则及新增监听器。准备失败时保留旧状态。相同端口上更换监听协议会产生绑定冲突，需另选端口或重启。对同一出口改名会触发连接重评估。未提供 Web UI、WebSocket、通用 UDP 转发或 TUN。
