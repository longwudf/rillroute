# 下游迁移指南

本指南仅给出集成方式；不改变 RustClash 或 ZTEClash 仓库、配置或运行实例。

## 1. 依赖与构建

在下游单独的开发分支固定已验收的 RillRoute 标签或完整提交，不追踪浮动 main。

```toml
[dependencies]
rillroute-core = { git = "https://github.com/longwudf/rillroute", tag = "v0.7.0", default-features = false, features = ["yaml", "dns", "quic", "embedded-geosite", "udp"] }
```

Linux 透明代理增加 `redirect` 或 `tproxy`；需要隧道时显式开启 `tun`、`wireguard`、`reality`、`vision`。以实际平台和协议清单选择 Feature。项目及衍生集成遵循 GPL-3.0-only；第三方数据保留其许可和来源。

## 2. 接口边界

- 宿主保留 Web UI、配置持久化、用户授权、更新、监听防火墙与系统路由。核心不启动控制器，也不替宿主配置防火墙。
- 通过 `Engine::builder` 接入配置、资源配额、设备查询、上游解析器和不阻塞的事件回调；在宿主 Tokio 运行时调用 `start`、`reload`、`shutdown`。
- 先验证候选配置，成功后才持久化；处理 reload 返回的断流数及失败回滚。节点标识和出口实际端点须保持稳定。
- 宿主特有域名（例如 `zteplus.org`）由宿主配置中的显式规则或 `AppConfig.rules.extra_direct` 提供，独立核心不强制直连。
- 配置、订阅、凭据、证书校验策略和本地鉴权不能因迁移而丢失或降级。

## 3. 验收与逐步切换

使用 [嵌入示例](../examples/router-embed) 和 [嵌入 API](embedding.md) 先在隔离测试环境验证启动、回滚、出口不变时保流、出口改变时精准断连、节点故障和有界队列。随后按相同负载对比旧版的协议成功率、空闲/峰值 RSS、CPU、延迟和吞吐，验证 DNS/Fake-IP、透明转发、内核 TUN 及资源释放。真实路由器逐台小流量灰度，保留旧可执行文件和配置，失败即回滚；不能以本地构建或探测成功代替实际转发验收。

Windows/macOS TUN 需要宿主设备注入，没有附带驱动；平台实测边界见 [基准报告](benchmarks.md)。两个下游项目需分别批准迁移。

## 从 v0.6.1 升级

1. 将 `ParsedBundle.nameserver_policy` 和节点一起写入对应的 `SubscriptionSource`。每个来源使用独立稳定的 ID。更新时整体替换策略，避免残留已删除的上游。旧 JSON 缺少该字段时默认为空。不要把订阅中的 DNS 设置写入宿主 LAN 配置。
2. Rust 结构体字面量需要补齐新增字段。`DialContext.nameserver_policy` 使用共享的 `Arc<NameServerPolicy>`，没有策略时可用 `Default::default()`。节点增加 `max_early_data` 与 `early_data_header_name`。经 `Engine` 构建的上下文自动继承所属来源。
3. 用 `dns_stats()`、`listener_health().await` 和 `with_roots(...).await` 接入面板和诊断。通过 `geo_ip_matcher` 注入现有精确地址库后，可移除宿主为 GEOIP,CN 生成的临时 CIDR 规则。先验证精确命中、排除、IPv6 及 classical 规则，再移除旧转换。
4. MIPS 默认档由 CI 用 Rust 1.96 的 rust-src 与 build-std 检查。编译检查不覆盖设备链接、安装包或实机吞吐。其他使用标准库 64 位原子类型的宿主模块仍需独立检查。
