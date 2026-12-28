# 嵌入 RillRoute

应用创建 Tokio 运行时并启用网络和计时器。使用本地路径依赖时，将路径替换为工作区的实际位置。

```toml
[dependencies]
rillroute-core = { path = "../rillroute/crates/rillroute-core", features = ["yaml", "dns", "quic", "embedded-geosite"] }
tokio = { version = "1", features = ["rt", "macros", "net", "time", "signal"] }
```

```rust
use rillroute_core::{Config, Engine};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), String> {
    let config = Config::from_yaml("mixed-port: 7890\nrules: [\"MATCH,DIRECT\"]")?;
    let engine = Engine::builder(config).build()?;
    let handle = engine.start().await?;
    assert!(handle.healthy().await);
    tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
    handle.shutdown().await;
    Ok(())
}
```

EngineHandle 可克隆。reload 接收完整候选 Config，返回需要断开的流数量。select_proxy 切换策略，telemetry 提供流量、事件及连接快照。通过 handle 切换节点可同时触发已建立连接重评估。关闭后重新创建引擎。

DeviceResolver 查询本地设备缓存，HostReporter.try_report 接收累计统计。两个回调都应立即返回，耗时 I/O 可通过有界队列委派。ResourceProvider 返回连接配额。ConfigStore 供宿主封装 JSON 读写，宿主负责在成功更新后持久化。旧 JSON 未包含独立监听器，需由宿主填充 Config.listeners。Config.standard 默认关闭，保留设备和预设分流。YAML 入口会开启该选项。

Web UI、认证策略、进程信号和控制器属于宿主。Core 不会自行启动 HTTP 控制器。使用 builder 的 upstream、ca_pem、devices、resources 和 reporter 设置实例参数。定时订阅更新通过 Config.sources 使用，更新结果保存在内存中。

## UDP

启用 `udp` 后，出站通过 `Outbound::dial_udp` 按目标建立 `UdpSession`。send 和 recv 每次处理一份完整数据报。默认实现返回 Unsupported。流式协议接收端应跨发送操作保留未完成的读取。使用 `EngineHandle::udp_sessions()` 观察当前会话数，退出前等待 `shutdown().await` 收回连接和队列配额。

## 可运行示例

`cargo run --locked -p router-embed` 运行[路由器集成示例](../examples/router-embed)。示例不需要 YAML，可随最小核心构建。回调不得同步执行耗时查询或阻塞写入。更新配置前先保留宿主原始 YAML，尤其是不会通过 JSON 序列化的设备与密钥字段。设备变更需要重启时，reload 会保留旧实例。

启用 tun 时可调用 `EngineBuilder::tun_device` 注入宿主 IP 设备。每次 read 和 write 对应完整 IP 报文，read 必须支持取消。设备在引擎关闭时释放。参阅 [TUN 平台边界](tun.md)。
