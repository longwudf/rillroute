# RillRoute v0.6.1 隔离环回基准

AMD Ryzen 5 7500F，6 核，容器可见 12 个逻辑 CPU。Alpine Linux v3.25，x86_64，内核 6.6.87.2-microsoft-standard-WSL2。Windows GNU 主机本地交叉编译的全功能静态 musl Release，SHA-256 为 `8550627231d687eebe11aa3c563dcef4d417ab9630b7a817e363579ea0e8d73e`。以下是单轮观测，未独占 CPU，期间宿主也有编译任务。客户端、回显服务、真实对端和 RillRoute 共享主机。结果受调度、Python 回显及缓冲影响，不能外推为路由器 WAN 性能。

## 复现

~~~sh
cargo build --release --locked --all-features -p rillroute --target x86_64-unknown-linux-musl
sh scripts/bench/run.sh target/x86_64-unknown-linux-musl/release/rillroute > bench.jsonl
~~~

可将参数替换为已解压的 x86_64 Linux musl 全功能发布文件。首次准备见[互操作套件](interop.md)。完全离线时提前准备 `rr-interop:local` 镜像，并将 `RILLROUTE_PEERS` 指向包含 [清单](../scripts/interop/peers.sha256) 中三个同名归档的目录。脚本核对哈希后使用 Docker `--network none`，仅容器内 lo 通信，临时密钥在 tmpfs 生成。首行记录环境和二进制摘要，随后每条路径一行。每项重启代理，DIRECT 也经 SOCKS5。前三个加密协议使用 sing-box 1.14.12，Vision 两项使用 Xray-core 26.12.22、VLESS 和 REALITY 混合组。内层 TLS 1.3 项还检查读写两个方向的直通日志。

## 有效吞吐与进程 CPU

单流与 8 流各持续约 3 秒，每流每轮发送 65,536 字节并逐字节校验回显。MB/s 只计一次有效载荷，1 MB 等于 10⁶ 字节。CPU 取 RillRoute 的 /proc 进程用户态和内核态时间差，100% 为一个逻辑核。JSON 中 single 和 multi 依次记录 MB/s、CPU 百分比和该段峰值 RSS（KiB）。

| 路径 | 单流 MB/s | CPU % | 8 流合计 MB/s | CPU % |
|---|---:|---:|---:|---:|
| DIRECT | 106.65 | 37.9 | 125.7 | 39.2 |
| SS-2022 | 40.23 | 88.0 | 44.49 | 100.0 |
| Hysteria2+Salamander | 12.04 | 66.1 | 11.99 | 75.4 |
| TUIC v5 | 33.04 | 88.3 | 37.83 | 100.0 |
| Vision TCP | 43.04 | 93.8 | 46.89 | 99.9 |
| Vision TLS 1.3 | 109.15 | 40.7 | 60.97 | 32.9 |

## 建连与首字节延迟（ms）

先预热 5 次，再测 100 条新连接，取升序第 50 和第 99 项。两项均从连接本地 SOCKS5 前起算。建连截至 SOCKS5 成功应答，内层 TLS 项还包含 TLS 握手。首字节截至收到 1 字节回显。允许底层会话复用。

| 路径 | 建连 P50 | P99 | 首字节 P50 | P99 |
|---|---:|---:|---:|---:|
| DIRECT | 0.52 | 0.689 | 0.804 | 0.984 |
| SS-2022 | 0.419 | 0.544 | 1.032 | 1.335 |
| Hysteria2+Salamander | 0.777 | 0.935 | 1.21 | 1.367 |
| TUIC v5 | 0.294 | 0.422 | 1.037 | 1.209 |
| Vision TCP | 3.952 | 26.407 | 4.619 | 27.232 |
| Vision TLS 1.3 | 5.547 | 6.585 | 6.021 | 7.232 |

## VmRSS（KiB）

就绪后静置 10 秒采样。延迟和吞吐测试后，分别维持 32 和 64 条活动流约 3 秒，每流每轮回显 1 KiB 后等待 20 ms，每 50 ms 采样取最大值。关闭所有客户端连接再等 10 秒。各项均低于 64 流阶段峰值，部分仍高于初始值。单轮回落无法排除长期泄漏，采样也可能错过瞬时峰值。

| 路径 | 空闲 | 32 流峰值 | 64 流峰值 | 回落 |
|---|---:|---:|---:|---:|
| DIRECT | 2816 | 3584 | 4208 | 2756 |
| SS-2022 | 2688 | 3612 | 4556 | 3080 |
| Hysteria2+Salamander | 2816 | 4700 | 5100 | 3928 |
| TUIC v5 | 2816 | 5012 | 5488 | 4556 |
| Vision TCP | 2816 | 5032 | 6380 | 2964 |
| Vision TLS 1.3 | 2944 | 4492 | 6284 | 2956 |

## AArch64 Linux musl 本地构建

与下表 v0.6.0 同一工具链，XZ 使用 `-T1 -6`。

| 档位 | ELF 字节 | XZ 字节 |
|---|---:|---:|
| 默认 | 3573432 | 1895564 |
| 全功能 | 3820024 | 2003016 |

# RillRoute v0.6.0 体积和互操作

在同一 Windows GNU 工具链下交叉编译 AArch64 Linux musl，使用锁定依赖、Release 和 xz -T1 -6。数据为本地构建，不同宿主的链接与压缩结果可能略有差异。

| 构建 | ELF 字节 | XZ 字节 |
| --- | ---: | ---: |
| v0.5.0 默认 | 3573480 | 1895476 |
| v0.6.0 默认 | 3573480 | 1895180 |
| v0.6.0 全功能 | 3816808 | 2001204 |

默认档 ELF 字节数保持不变。默认依赖图不含 ML-KEM、hybrid-array、SHA-3 和 Keccak。全功能档引入可选纯 Rust ML-KEM-768。未重测路由器 RSS。两个版本的真实 REALITY 对端各完成三轮内层 HTTPS 回显，每个方向合计 458785 字节正文，详见[互操作验证](interop.md)。

# RillRoute v0.4.0 体积测量

AArch64 Linux musl，锁定依赖的 Release 构建，压缩命令为 `xz -T1 -6`。两个 ELF 均无 PT_INTERP 和 DT_NEEDED。

| 构建 | ELF 字节 | XZ 字节 |
| --- | ---: | ---: |
| 默认 | 3556136 | 1888240 |
| 全功能 | 3772504 | 1981992 |

本版的协议回归使用本地受控端点。下方内存与吞吐数据沿用历史版本。

# RillRoute v0.3.0 验收报告

发布产物的运行时代码为 `5548f7c`。后续提交只更新测试、说明和验收记录。Windows GNU 主机使用 Rust 1.96.0，AArch64 Linux musl 两档构建均通过体积门禁。

## 产物与门禁

| AArch64 Linux musl | 默认 | 全功能 |
|---|---:|---:|
| ELF 字节 | 3,499,728 | 3,710,096 |
| XZ 字节 | 1,864,732 | 1,956,664 |
| ELF 实测 / 限额，MiB | 3.338 / 3.50 | 3.538 / 5.00 |
| XZ 实测 / 限额，MiB | 1.778 / 1.90 | 1.866 / 2.60 |
| PT_INTERP / DT_NEEDED | 0 / 0 | 0 / 0 |
| ring、OpenSSL、BoringSSL、aws-lc 有效依赖 | 0 | 0 |

1 MiB 等于 1,048,576 字节。Release 使用 opt-level z、fat LTO、单 codegen unit、strip 和 panic abort。全功能相对默认增加 210,368 字节 ELF 和 91,932 字节 XZ，均未触发 4.60 / 2.40 MiB 分析阈值。

```sh
target=aarch64-unknown-linux-musl
for mode in default full; do
  set --
  if [ "$mode" = full ]; then set -- --all-features; fi
  cargo build -p rillroute --release --locked --target "$target" "$@"
  cargo tree -p rillroute --locked --target "$target" -e normal,build --prefix none "$@"
  bin=target/$target/release/rillroute
  readelf -lW -dW "$bin"
  wc -c < "$bin"
  xz -T1 -6 -c "$bin" | wc -c
done
```

两档均未链接额外的 C 协议或密码学实现。Linux 系统调用使用 libc Rust 绑定，静态目标含 musl 运行时。blake3 使用 pure，依赖图中的 cc 是 Rust 构建工具，未在目标构建脚本输出中发现原生对象或静态归档。Cargo.lock 包含 quinn-proto 的 WASM 目标依赖 ring，AArch64 有效图不含 ring。Windows GNU 使用 Windows 系统 DLL，包括 msvcrt.dll。Windows 包不带 Wintun。

## 里程碑曲线

每行分别构建该阶段的全部功能。增量相对上行，P3.1 同时包含此前 TPROXY 修订。P3.2 记录首轮交叉构建，后续超时修复 `78de627` 已包含在 P3.3 和最终版本中。

| 阶段 | 提交 | ELF 字节 | 增量 | XZ 字节 | 增量 |
|---|---|---:|---:|---:|---:|
| v0.2.0 | 1726060 | 3,501,888 | — | 1,865,684 | — |
| P3.1 REALITY / Vision | b6fff63 | 3,555,792 | +53,904 | 1,890,696 | +25,012 |
| P3.2 WireGuard / TCP 栈 | c141584 | 3,669,648 | +113,856 | 1,939,224 | +48,528 |
| P3.3 TUN | 7252905 | 3,710,064 | +40,416 | 1,956,392 | +17,168 |
| P3.4 发布构建 | 5548f7c | 3,710,096 | +32 | 1,956,664 | +272 |

### 默认 CLI 分别增加单个 Feature

| 新增 Feature | ELF 字节 | ELF 增量 | XZ 字节 | XZ 增量 |
|---|---:|---:|---:|---:|
| reality | 3,527,680 | 27,952 | 1,877,864 | 13,132 |
| vision | 3,542,848 | 43,120 | 1,885,188 | 20,456 |
| wireguard | 3,614,208 | 114,480 | 1,912,044 | 47,312 |
| tun | 3,604,592 | 104,864 | 1,909,848 | 45,116 |

单项增量有共享部分，不能直接相加。全功能另含 tproxy。默认档不引入 smoltcp。两档有效依赖图相差六个包，分别为 smoltcp 0.12.0、managed、heapless、hash32、byteorder 和 bitflags 1.x。共享协议栈与节点状态均按需初始化。

## 自动化测试

Windows x86_64 GNU 工作区在每组运行 cargo check、cargo clippy 和 cargo test，均使用 --locked --workspace --all-targets，Clippy 开启 -D warnings。30 项命令通过，未产生警告。除前两行外均关闭默认 Feature。

| 组合 | 通过用例数 |
|---|---:|
| 全功能 | 53 |
| 默认 | 40 |
| 最小 | 6 |
| reality | 10 |
| wireguard | 16 |
| tun | 13 |
| vision | 8 |
| yaml,wireguard | 26 |
| yaml,tun,dns | 32 |
| wireguard,tun | 16 |

Linux x86_64 musl 在 WSL2 独立网络命名空间通过 57 项工作区测试，包含原生 /dev/net/tun 回环、透明套接字及无特权 Mock TUN。另外两个独立内核 WireGuard 用例分别在新建的网络命名空间通过，共 59 项不同用例。需要独立 HTTP/3 回显设施的旧 quic_echo 用例本次未运行。AArch64 默认、最小、reality、wireguard、tun、全功能六组严格 Clippy、格式检查、核心库独立打包及本地重新编译通过。Windows 发布 CLI 校验了最小配置及三个协议文档中的 YAML。router-embed 单独运行及测试通过。

- Linux 6.6.87.2 内核 WireGuard 对端使用 PSK，验证 IPv4/IPv6 TCP 与 UDP 收发。约 121 秒完成第二次握手，并在原 TCP、UDP 会话继续收发。测试还拒绝了篡改 mac1 的响应。保活测试单独计数空数据包，排除握手确认包。静默 UDP 对端用例检查重试更新临时密钥，等待 15 秒生产超时并确认没有发布失败的隧道。
- 独立受控路径覆盖 Mock TUN、DNS 劫持、Fake-IP 分流与回包源还原、WireGuard 隧道内 DNS、TCP 与 UDP、配置错误回滚、保持原出口和切换出口精准断连。IPv6 UDP 封装与错误校验和另有单测。
- 固定向量覆盖 mac1。非零 reserved、Cookie Reply 与 mac2、同时间及回退时钟、64 位重放窗口和过期拒绝使用本地构造报文验证。没有访问 WARP 或对公网施压。
- REALITY 和 Vision 测试使用本地 TLS 端点，覆盖认证失败、内层 TLS 1.3、双向直通和 XUDP。未测试第三方生产节点。ClientHello 模板不提供完整 uTLS。
- Linux CLI 使用原生 TUN。自动路由与严格路由由宿主管理，开启对应选项会报错。macOS utun 和 Windows Wintun 只提供宿主设备接口，未运行这两个平台的驱动测试。macOS 检查已写入 CI，本轮未在 macOS 主机执行。

## 内存

在 WSL2 x86_64 Linux musl Release 上读取 /proc/PID/status。空闲样本使用独立网络命名空间，启动 3 秒后发送 SIGHUP，第 10 秒读取。活动测试使用原生 TUN、Linux 内核 WireGuard 对端、Fake-IP、隧道内 DNS 和本机受控回显服务。以下为进程 RSS，单位 KiB。

| 场景 | VmRSS | RssAnon | VmHWM |
|---|---:|---:|---:|
| 默认档，最小配置 | 2,304 | 256 | 2,304 |
| 全功能，最小配置 | 2,560 | 256 | 2,560 |
| 全功能，原生 TUN 空闲 | 2,560 | 256 | 2,560 |
| TUN 经 WireGuard，32 条已建立 TCP 连接 | 4,736 | 2,048 | 4,736 |
| 热重载后确认 32 条原连接可用，关闭流约 2 秒 | 3,236 | 548 | 4,864 |

活动样本为小报文轻载，采用桌面内存档。没有填满所有窗口，不能作为满载上限、吞吐量或 AArch64 真机 RSS。未单独测量 REALITY、Vision、单隧道空闲时的 RSS。没有在用户路由器上运行。

| 资源档位 | 单向 TCP 窗口 | 用户态 TCP 套接字上限 | 收发缓冲最大合计 |
|---|---:|---:|---:|
| 低内存 | 16 KiB | 32 | 1 MiB |
| 标准 | 32 KiB | 96 | 6 MiB |
| 桌面 | 64 KiB | 192 | 24 MiB |

上限按引擎共享。每个用户态 TCP 套接字有收发两个窗口，TUN 转入 WireGuard 的单条 TCP 连接会占两个套接字。表中配额不含协议状态、任务、NAT、密钥、队列、系统内核缓冲或分配器开销。

更多配置见 [WireGuard](wireguard.md)、[TUN](tun.md)、[VLESS](vless.md) 和 [嵌入示例](../examples/router-embed)。

## Phase 4 发布前复验（2026-12-28）

Windows GNU / Rust 1.96.0 本机实际复验：默认档 41 项通过、全功能档 54 项通过；两档各有一个依赖独立 QUIC/H3 回显设施的旧用例被明确忽略。格式检查及两档 Clippy `-D warnings` 通过。移除宿主专用域名硬编码并添加显式直连规则回归。

| AArch64 musl（本轮构建） | 默认 | 全功能 |
|---|---:|---:|
| ELF 字节 | 3,499,648 | 3,710,080 |
| XZ preset 6 字节（本机 Python liblzma） | 1,864,856 | 1,956,700 |
| 静态 ELF | 通过 | 通过 |
| 禁用原生密码库有效依赖 | 通过 | 通过 |

ELF SHA256：默认 `5f401dbfee0f6393377ed5108a3c420c4c04f303dd400a6bbe2f661679c25f0c`，全功能 `074f9dbe5c881e66635a9223886d728cf2c1f505fd94339c32aff68b0d0a1990`。以上为本机构建，不替代 GitHub Release 实际产物摘要；本轮未重新测量路由器 RSS 或真实第三方节点。GitHub Release 必须等 CI 和所有平台构建通过后自动发布。
