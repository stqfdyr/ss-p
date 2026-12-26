# ss-p

[![CI](https://github.com/stqfdyr/ss-p/actions/workflows/ci.yml/badge.svg)](https://github.com/stqfdyr/ss-p/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

Rust 实现的 Shadowsocks 2022（[SIP022](https://shadowsocks.org/doc/sip022.html)）单用户服务端，直连出站，仅面向 Linux。

## 特性

- 协议：`2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm`，支持 TCP 与 UDP；握手失败静默保持后 RST。
- 出站：直连，Happy Eyeballs，默认拒绝非公网目的地址。
- DNS：内置解析器与缓存，支持 stale 与负缓存；不写 `dns.servers` 时用 `/etc/resolv.conf`（其中 `fe80::1%eth0` 这样按接口名写的服务器，非特权运行时要 Linux 5.7）。
- 运维：热重载、状态与诊断命令、结构化日志与日志分析、systemd 沙箱单元。

不计划支持：chacha20、SIP023 多用户、UDP over TCP、多路复用、规则分流、代理出站。

## 安装

预编译版本见 [Releases](https://github.com/stqfdyr/ss-p/releases)（Linux x86_64 静态 musl，`x86-64-v3`，附带校验和与构建来源证明）。

从源码构建（去掉 `--target` 即按本机目标构建）：

```sh
cargo build --release --locked --target x86_64-unknown-linux-musl -p ssp
```

## 快速开始

最小 `config.toml`：

```toml
listen = ["[::]:8388"]  # 只收 IPv6；要 IPv4 再加 "0.0.0.0:8388"
method = "2022-blake3-aes-128-gcm"
psk_file = "psk"
```

```sh
ssp generate psk > psk && chmod 600 psk
ssp check -c config.toml
ssp run -c config.toml
```

部署用的示例配置与 systemd 单元：[`dist/config.toml`](dist/config.toml)、[`dist/ssp.service`](dist/ssp.service)。

ssp 按 1 MiB 申请 UDP 接收缓冲，来不及处理时每个 UDP 会话最多占 2 MiB 内核内存（`net.core.rmem_default` 更大时以它为准）。Linux 6.17 及更早默认只给到约 208 KiB，突发时会多丢一些包：UDP 流量大（几百 Mbps 以上）时把 `net.core.rmem_max` 提到 1 MiB，再重启 ssp。

## 常用命令

```sh
ssp run / check / reload                      # 运行、校验配置、热重载
ssp status / conns                            # 服务状态与活跃连接
ssp config show|get|set|unset|diff            # 查看、修改配置，对比生效差异
ssp dns lookup|flush                          # DNS 缓存查询与清空
ssp log level|stats|top|conns|errors|rejects  # 调整日志级别或分析日志
ssp probe / doctor / share                    # 自检、诊断与生成 ss:// 链接
```

完整命令与选项见 `ssp commands` 和 `ssp help <命令>`；所有命令支持 `--json`，默认配置路径为 `SSP_CONFIG` 或 `/etc/ssp/config.toml`。

## 参与

开发与提交见 [CONTRIBUTING.md](CONTRIBUTING.md)，漏洞报告见 [SECURITY.md](SECURITY.md)。

## 许可证

[GPL-3.0-or-later](LICENSE)。实现时参照了 [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) 与 [sing-box](https://github.com/SagerNet/sing-box)。ss-p 与 sing-box 项目没有关联，也未经其认可。
