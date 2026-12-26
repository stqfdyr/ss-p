# 参与贡献

欢迎提 issue 和 PR。动手写较大的改动之前，先开 issue 说明想法，免得白做。

## 范围

ss-p 刻意保持小：只做 SIP022 的两种 AES-GCM 方法、单用户、直连出站。新的协议方法、多用户、规则分流、代理出站这类功能不在计划内。

## 质量门槛

提交前本地跑通：

```sh
cargo xtask ci
```

依次是 fmt、clippy（pedantic，警告即错误，函数不超过 60 行）、测试、`cargo deny`。没用到的依赖由 cargo 自带的 `unused_dependencies` lint 在编译时报错。CI 还会构建 musl 静态版、用优化过的二进制查换掉的密钥有没有留在内存里（`cargo test --release -p ssp --test cli in_memory`）、跑与 shadowsocks-rust 的互通测试；fuzz 在合入 main 后和每周定时跑，PR 上只检查 fuzz 工程能编译。改了解析器的话，提交前在本地跑 `cargo xtask fuzz`。

代码约定：

- 协议行为以 SIP022 规范原文为准，不以其他实现为准；偏离规范的地方要在代码注释里说明理由。
- `ss2022` 与 `ssp-dns` 不做 IO：不依赖 tokio，不读时钟，不碰 socket。
- `unsafe` 只允许出现在 `ssp-net`，每个块写 `// SAFETY:`；其他 crate `#![forbid(unsafe_code)]`。
- 热路径不分配、不 `unwrap`；错误用 `thiserror` 定义，用 `Result` 传递。
- 新增依赖要在 `Cargo.toml` 里写明用途，并通过 `cargo deny`。
- 协议解析器要有 fuzz 目标；性能相关的改动附上改动前后的数字。
- 代码注释用英文，简洁，写约束和理由。

## 手动维护的版本

Dependabot 只管 crate 和 action 的版本。下面这些钉在文件里，需要手动升级：

| 版本 | 位置 |
|---|---|
| Rust 工具链 | `rust-toolchain.toml`；`clippy.toml` 和 `Cargo.toml` 里的 MSRV 一起改 |
| fuzz 用的 nightly | `.github/workflows/ci.yml` 的 `FUZZ_TOOLCHAIN` |
| cargo-deny、cargo-nextest、cargo-fuzz | `.github/workflows/ci.yml` 里 `tool:` 后的版本 |
| 互通测试用的 shadowsocks-rust | `.github/workflows/ci.yml` 的 `SS_RUST_VERSION` 和 `SS_RUST_SHA256` |

升级工具前先看它的更新日志，默认行为变了的要在配置里写明。

## 提交

- PR 以 squash 合并，PR 标题就是 main 上的提交信息：一句话写清改了什么，例如「DNS 应答按 RFC 判名字长度与 TTL」。分支里的提交信息随意。
- 一个 PR 做一件事；行为变了，测试和文档（README、`dist/` 里的注释）一起改。

## 许可证

提交的贡献按 [GPL-3.0-or-later](LICENSE) 授权。
