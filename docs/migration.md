# 下游迁移指南

本指南仅给出集成方式；不改变 RustClash 或 ZTEClash 仓库、配置或运行实例。

## 1. 依赖与构建

在下游单独的开发分支固定已验收的 RillRoute 标签或完整提交，不追踪浮动 main。

```toml
[dependencies]
rillroute-core = { git = "https://github.com/longwudf/rillroute", tag = "v0.3.1", default-features = false, features = ["yaml", "dns", "quic", "embedded-geosite", "udp"] }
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
