# 参与开发

提交信息使用中文，说明变更动机与影响。修改运行时请附可离线运行的回归测试。不要提交真实配置、令牌、构建产物或临时调试工具。

```sh
cargo fmt --all -- --check
cargo check --workspace --locked --all-targets
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo test --workspace --no-default-features --locked
cargo test -p rillroute-core --features dns,yaml --locked
cargo package -p rillroute-core --all-features --locked
```

引入依赖前检查所有启用目标与 Feature 的依赖树、构建脚本、许可和原生链接情况。保留纯 Rust 协议栈与 GPL-3.0-only 兼容性。体积限制见 [资源基线](docs/baseline.md)。
