# RillRoute

Version 0.7.0 adds per-subscription DNS policies for node endpoints, WebSocket Early Data and HTTPUpgrade. Embedded hosts can inspect DNS counters and individual listeners, reuse private CA roots and supply precise GeoIP decisions for local and external classical rules. CI checks the default router configuration on both MIPS byte orders. See the [migration guide](docs/migration.md).

Version 0.6.1 offers X25519MLKEM768 and X25519 in one TLS 1.3 handshake. The default router build excludes ML-KEM. Xray-core 25.6.8 and 26.12.22 passed TCP, XUDP and bidirectional Vision direct-copy tests with inner TLS 1.3. The outer handshake supports one [HelloRetryRequest](docs/vless.md), tested against a controlled local peer.

The CLI supports scheduled HTTPS rule updates with backoff, atomic disk caching and offline reloads. The release includes OpenWrt ipk and APK v3 packages for three architectures. See [service and container deployment](docs/deployment.md) and [reproducible peer tests and version limits](docs/interop.md).

A lightweight Rust proxy and routing engine for embedded Linux, containers and desktop clients. A single-threaded Tokio runtime, bounded connections and lazy GeoSite decoding keep memory use predictable. The engine uses no garbage collector.

Local AArch64 Linux musl builds of v0.7.0 measure 3.445 MiB by default and 3.677 MiB with all features. XZ preset 6 reduces those files to 1.823 and 1.925 MiB respectively. In v0.6.1 tests on isolated WSL2 Linux x86_64 loopback (Ryzen 5 7500F), single-stream echo reached 106.65 MB/s with DIRECT and 109.15 MB/s with Vision over inner TLS 1.3. Peak RSS across six paths with 64 lightly loaded streams ranged from 4208 to 6380 KiB. Router WAN performance requires separate testing. See [measurements and limits](docs/benchmarks.md).

```sh
cargo run --locked --release -p rillroute -- -t -f configs/minimal.yaml
cargo run --locked --release -p rillroute -- -f configs/minimal.yaml
```

The example binds a local HTTP and SOCKS5 TCP listener on port 7890. Non-transparent DIRECT TCP destinations and outbound delay probes require public IPs; transparent/TUN LAN routing remains supported. Controller WebSocket clients must answer Ping frames, and unknown obfuscation types are rejected. Version 0.4.0 supports Hysteria2 Salamander, REALITY TLS 1.3 KeyUpdate, DNS over TLS and IPv6 REDIRECT on Linux. The controller can flush DNS and unpinned Fake-IP entries and refresh an individual HTTPS rule provider. Send SIGHUP on Unix or use the optional REST controller to reload the file. Existing flows stay connected when their outbound remains unchanged. Automatic groups share a four-probe budget and use latency tolerance to limit unnecessary switches.

Set `udp: true` globally and on UDP-capable nodes. The controller supports authenticated streams for traffic, memory, logs and connections. Enable `tproxy` at build time for transparent IPv4 and IPv6 listeners on Linux.

Enable the optional `reality` and `vision` features with `--features reality,vision` for VLESS over TCP. Vision uses single-session XUDP for UDP traffic. ClientHello profiles approximate selected fields and do not provide full uTLS emulation. See [configuration and test coverage](docs/vless.md).

Build with `--features wireguard,tun` to add dual-stack [WireGuard](docs/wireguard.md) outbound connections and [TUN](docs/tun.md) ingress. Both features share a bounded smoltcp TCP stack. Raw UDP packets use the existing session table and preserve the original Fake-IP on replies. Linux has a native TUN backend. Routes and egress exclusions are host-managed. macOS and Windows require a host-supplied packet device. The package contains no Wintun driver.

Loopback tests cover Linux kernel WireGuard rekeying and injected TUN packets. The [measurement report](docs/benchmarks.md) distinguishes these results from untested platforms and provider services. Run `cargo run --locked -p router-embed` for an offline example of resource limits, host callbacks, reload rollback and shutdown.

See [downstream migration](docs/migration.md) for staged integration and rollback. Download verified multi-platform assets from [Releases](https://github.com/longwudf/rillroute/releases).

Embed [rillroute-core](crates/rillroute-core) in your own Tokio runtime. [GPL-3.0-only](LICENSE) · [Attribution](NOTICE) · [中文](README.md)
