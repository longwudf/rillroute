# 真实对端互操作

该套件只手动执行，不进入常规 push CI。使用 x86_64 Linux、Docker、curl、sha256sum 和启用全部功能的静态 musl 二进制。可直接传入已解压的 Linux x86_64 发布文件。

~~~sh
cargo build --release --locked --all-features -p rillroute --target x86_64-unknown-linux-musl
sh scripts/interop/run.sh target/x86_64-unknown-linux-musl/release/rillroute
~~~

首次准备需要联网下载对端归档及容器工具。脚本固定对端版本和 SHA-256，运行期关闭容器网络，只向独立网络命名空间授予 NET_ADMIN，在 lo 上添加仅容器内部有效的测试地址。没有外部路由。凭据、UUID、X25519 密钥、临时 CA 和服务证书在 tmpfs 中生成，容器退出后销毁。测试工具不链接进 Rust 产物。

## v0.5.0 验证范围

| 项目 | 对端 | 实测结果 |
| --- | --- | --- |
| Hysteria2 + Salamander | sing-box 1.14.12 | TCP、UDP 回显通过 |
| TUIC v5 | sing-box 1.14.12 | TCP、原生 UDP 回显通过 |
| SS-2022 AES-128-GCM | sing-box 1.14.12 | TCP、UDP 回显通过 |
| VLESS + REALITY + Vision | Xray-core 25.6.8 | TCP 和 XUDP 回显通过 |
| VLESS + REALITY | Xray-core 26.12.22 | 实测认证失败，该版本要求混合密钥交换。当前客户端仅支持 X25519 |
| DoT | Python TLS 本地 DNS 服务 | IP 证书校验和 A 记录查询通过 |
| HTTPS 规则集 | 临时 CA 签发的本地服务 | 后台下载、控制器手动更新及落盘、离线 HUP 和冷启动通过 |

每个代理测试通过 RillRoute 的 SOCKS5 CONNECT 与 UDP ASSOCIATE 传递随机数据，检查回包内容与 UDP 地址。任何失败均返回非零退出码。固定测试套件使用上表通过的对端版本。上述结果不覆盖所有服务端版本、长时网络抖动、实际公网、Vision 内层 TLS 直通切换、端口跳跃或所有密码套件。
