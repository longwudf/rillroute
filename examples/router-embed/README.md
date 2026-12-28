# 路由器宿主集成

从工作区根目录执行 `cargo run --locked -p router-embed`，或执行 `cargo test --locked -p router-embed`。示例使用本机临时端口和手工构建的 Config，不访问公网。它通过有界通道接收采样，从缓存查询设备标识，用 256 MiB 内存档选择 64 个连接槽位。

示例故意让新监听端口发生冲突。确认回滚后，它通过原监听发起一条由 REJECT 处理的 HTTP CONNECT，请求收到 502 表示拒绝策略生效。随后切换到 DIRECT，执行健康检查和优雅关闭，并重新绑定端口确认释放。生产宿主应通过自己的设备缓存和资源监测实现三个接口。

详见[嵌入指南](../../docs/embedding.md)。
