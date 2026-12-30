# 真实对端互操作

该套件只手动执行，不进入常规 push CI。使用 x86_64 Linux、Docker、curl、sha256sum 和启用全部功能的静态 musl 二进制。可直接传入已解压的 Linux x86_64 发布文件。

~~~sh
cargo build --release --locked --all-features -p rillroute --target x86_64-unknown-linux-musl
sh scripts/interop/run.sh target/x86_64-unknown-linux-musl/release/rillroute
~~~

首次准备需要联网下载对端归档及容器工具。脚本固定对端版本和 SHA-256，运行期关闭容器网络，只向独立网络命名空间授予 NET_ADMIN，在 lo 上添加仅容器内部有效的测试地址。没有外部路由。凭据、UUID、X25519 密钥、临时 CA 和服务证书在 tmpfs 中生成，容器退出后销毁。测试工具不链接进 Rust 产物。

## v0.7.0 验证范围

以下 14 项在隔离网络中运行。另有 Rust 回环测试覆盖 WS 首包、HTTPUpgrade 与来源 DNS。这些新增功能尚未在外部服务端矩阵中逐一验证。

| 项目 | 对端 | 实测结果 |
| --- | --- | --- |
| Hysteria2 + Salamander | sing-box 1.14.12 | TCP、UDP 回显通过 |
| TUIC v5 | sing-box 1.14.12 | TCP、原生 UDP 回显通过 |
| SS-2022 AES-128-GCM | sing-box 1.14.12 | TCP、UDP 回显通过 |
| VLESS + REALITY + Vision | Xray-core 25.6.8 | 0x001d，TCP、XUDP 与 HTTPS 双向直通通过 |
| VLESS + REALITY + Vision | Xray-core 26.12.22 | 0x11ec，TCP、XUDP 与 HTTPS 双向直通通过 |
| DoT | Python TLS 本地 DNS 服务 | IP 证书校验和 A 记录查询通过 |
| HTTPS 规则集 | 临时 CA 签发的本地服务 | 后台下载、控制器手动更新及落盘、离线 HUP 和冷启动通过 |

每个代理测试通过 RillRoute 的 SOCKS5 CONNECT 与 UDP ASSOCIATE 传递随机数据，检查回包内容与 UDP 地址。任何失败均返回非零退出码。固定测试套件使用上表通过的对端版本。上述结果不覆盖所有服务端版本、长时网络抖动、实际公网、端口跳跃或所有密码套件。

## 版本差异与验收证据

用 v0.5.0 连接 26.12.22 时，服务端在认证阶段拒绝仅含 X25519 的 ClientHello。对端依赖分别锁定在 [25.6.8 的 REALITY 修订](https://github.com/XTLS/REALITY/blob/50752aec6bfb/tls.go) 和 [26.12.22 的 REALITY 修订](https://github.com/XTLS/REALITY/blob/4bb46b2afd8b/tls.go)。前者查找独立 X25519 公钥。后者要求先出现长度 1216 的混合份额，若有独立 X25519 则优先取它认证，否则取混合份额的最后 32 字节。客户端让 supported_groups 和 key_share 中两组的顺序一致。实测沿用原 SessionId 版本字段及证书验证即可通过。

两个 REALITY 目标均位于容器内。25.6.8 的目标限制为 X25519，26.12.22 的目标支持混合协商。测试源站需确认 SNI，未确认时在 26.12.22 观察到 EncryptedExtensions 的 padding 为负，尽管 SessionId 认证已通过。测试保留 CA 与主机名验证。测试只代表这两个具体版本和目标配置。

套件在同一条 TLS 1.3 连接中分段 POST 65,537、131,101 和 262,147 字节随机数据，逐字节检查响应并完成 TLS 关闭。通过 RILLROUTE_INTEROP_TRACE 开启仅含协商组及直通方向的诊断，按请求检查新增日志。即使回显正确，缺少任一方向的直通标记也判为失败。该环境验证应用层数据完整性及用户态直通，不测公网性能、内核零拷贝或所有浏览器指纹。
