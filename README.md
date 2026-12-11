# ss-p

[![CI](https://github.com/stqfdyr/ss-p/actions/workflows/ci.yml/badge.svg)](https://github.com/stqfdyr/ss-p/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

Rust 实现的 Shadowsocks 2022（[SIP022](https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md)）单用户服务端，直连出站，仅面向 Linux。

## 特性

- 协议：`2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm`，支持 TCP 与 UDP；握手失败静默保持后 RST。
- 出站：直连，默认拒绝非公网目的地址。
- DNS：内置解析器与缓存，支持 stale、负缓存与 Happy Eyeballs。
- 运维：热重载、控制 socket、状态/连接/DNS/诊断命令、结构化日志与日志分析、systemd 沙箱单元。

不计划支持：chacha20、SIP023 多用户、UDP over TCP、多路复用、规则分流、代理出站。

## 安装

预编译版本见 [Releases](https://github.com/stqfdyr/ss-p/releases)（Linux x86_64 静态 musl，`x86-64-v3`，附带校验和与构建来源证明）。

从源码构建：

```sh
cargo build --release --locked --target x86_64-unknown-linux-musl -p ssp  # 静态 musl，x86-64-v3
cargo build --release --locked -p ssp                                      # 本机构建
```

## 快速开始

```sh
ssp generate psk > psk && chmod 600 psk
```

最小 `config.toml`：

```toml
listen = ["[::]:8388"]
method = "2022-blake3-aes-128-gcm"
psk_file = "psk"
```

```sh
ssp check -c config.toml
ssp run -c config.toml
```

完整示例配置与 systemd 单元见 [`dist/config.toml`](dist/config.toml) 和 [`dist/ssp.service`](dist/ssp.service)。

## 常用命令

```sh
ssp run / check / reload                      # 运行、校验配置、热重载
ssp status / conns                            # 服务状态与活跃连接
ssp config show|get|set|diff                  # 查看、修改配置或对比生效差异
ssp dns lookup|flush                          # DNS 缓存查询与清空
ssp log level|stats|top|conns|errors|rejects  # 调整日志级别或分析日志
ssp probe / doctor / share                    # 自检、诊断与生成 ss:// 链接
```

完整命令与选项见 `ssp commands` 和 `ssp help <命令>`；所有命令支持 `--json`，默认配置路径为 `SSP_CONFIG` 或 `/etc/ssp/config.toml`。

## 开发

```sh
cargo xtask ci
```

详见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [SECURITY.md](SECURITY.md)。

## 许可证

[GPL-3.0-or-later](LICENSE)。

实现时参照了 [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) 与 [sing-box](https://github.com/SagerNet/sing-box)。ss-p 与 sing-box 项目没有关联，也未经其认可。
