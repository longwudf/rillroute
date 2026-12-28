# RillRoute

A lightweight Rust proxy and routing engine for embedded Linux, containers and desktop clients. A single-threaded Tokio runtime, bounded connections and lazy GeoSite decoding keep memory use predictable. The engine uses no garbage collector.

The full v0.2.0 AArch64 musl build measures 3.340 MiB before compression and 1.779 MiB with XZ preset 6. Memory consumption depends on traffic, rules and the host.

```sh
cargo run --locked --release -p rillroute -- -t -f configs/minimal.yaml
cargo run --locked --release -p rillroute -- -f configs/minimal.yaml
```

The example binds a local HTTP and SOCKS5 TCP listener on port 7890. Send SIGHUP on Unix or use the optional REST controller to reload the file. Existing flows stay connected when their outbound remains unchanged. Automatic groups share a four-probe budget and use latency tolerance to limit unnecessary switches.

Set `udp: true` globally and on UDP-capable nodes. The controller supports authenticated streams for traffic, memory, logs and connections. Enable `tproxy` at build time for transparent IPv4 and IPv6 listeners on Linux.

Enable the optional `reality` and `vision` features with `--features reality,vision` for VLESS over TCP. Vision uses single-session XUDP for UDP traffic. ClientHello profiles approximate selected fields and do not provide full uTLS emulation. See [configuration and test coverage](docs/vless.md).

Embed [rillroute-core](crates/rillroute-core) in your own Tokio runtime. [GPL-3.0-only](LICENSE) · [Attribution](NOTICE) · [中文](README.md)
