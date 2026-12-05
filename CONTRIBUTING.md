# 参与贡献

欢迎提 issue 和 PR。动手写较大的改动之前，先开 issue 说明想法，免得白做。

## 范围

ss-p 刻意保持小：只做 SIP022 的两种 AES-GCM 方法、单用户、直连出站。新的协议方法、多用户、代理出站这类功能不在计划内。

## 质量门槛

提交前本地跑通：

```sh
cargo xtask ci
```

依次是 fmt、clippy（pedantic，警告即错误）、测试、`cargo deny`、`cargo machete`。CI 还会构建 musl 静态版、跑与 shadowsocks-rust 的互通测试；fuzz 在合入 main 后和每周定时跑，PR 上只检查 fuzz 工程能编译。改了解析器的话，提交前在本地跑 `cargo xtask fuzz`。

代码约定：

- 协议行为以 SIP022 规范原文为准，不以其他实现为准；偏离规范的地方要在代码注释里说明理由。
- `ss2022` 与 `ssp-route` 不做 IO：不依赖 tokio，不读时钟，不碰 socket。
- `unsafe` 只允许出现在 `ssp-net`，每个块写 `// SAFETY:`；其他 crate `#![forbid(unsafe_code)]`。
- 热路径不分配、不 `unwrap`；错误用 `thiserror` 定义，用 `Result` 传递。
- 新增依赖要在 `Cargo.toml` 里写明用途，并通过 `cargo deny`。
- 协议解析器要有 fuzz 目标；性能相关的改动附上改动前后的数字。
- 代码注释用英文，简洁，写约束和理由。

## 提交

- 提交信息用英文，首行 `<crate 或范围>: <祈使句>`，例如 `ss2022: reject truncated UDP packets`。
- 一个 PR 做一件事；行为变了，测试和文档一起改。

## 许可证

提交的贡献按 [GPL-3.0-or-later](LICENSE) 授权。
