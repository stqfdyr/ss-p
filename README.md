# ss-p

[![CI](https://github.com/stqfdyr/ss-p/actions/workflows/ci.yml/badge.svg)](https://github.com/stqfdyr/ss-p/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

Rust 实现的 Shadowsocks 2022（[SIP022](https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md)）服务端，支持按规则分流。

## 特性

- **协议**：`2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm`，单用户，TCP 与 UDP。时间戳、盐重放池、UDP 滑动窗口都按规范原文实现，整包校验通过之后才更新状态。
- **抗探测**：握手失败时不回任何数据，连接保持到固定时长后 RST，从外部看不出失败在哪一步。
- **分流**：路由规则与规则集兼容 sing-box 的格式，支持源格式 JSON 和二进制 `.srs`（v1–v5）。本地规则集文件改了自动重载；远程规则集定时更新，用 ETag 复验，下载失败时继续用缓存。动作有 `route`、`route-options`、`reject`、`resolve`、`sniff`，可嗅探 TLS、HTTP 和跨数据报的 QUIC。
- **出站防护**：默认拒绝连 IANA 特殊用途地址注册表里不在公网可达的地址（回环、私网、链路本地、CGNAT、文档与基准测试地址等），尚未分配的 IPv6 地址（`2000::/3` 之外），以及组播和内嵌这类 IPv4 地址的 IPv6 形式（IPv4 映射、NAT64 知名前缀、6to4、Teredo）；域名解析出来的地址同样检查。本机自己的公网地址不在其列（同机托管的网站照常可达），只想本机访问的服务请绑在 `127.0.0.1`，不要只靠防火墙挡外部。服务端主机若用 fake-ip 的 DNS（多在 198.18.0.0/15），请在 `[dns] servers` 里写不经它劫持的真实上游，不要为此关掉 `block_private`。
- **DNS**：内置解析器与缓存，支持过期仍可用（stale）、负缓存，连接时用 Happy Eyeballs。
- **运维**：SIGHUP 或 `ssp reload` 热重载，已有连接不断；控制 socket 提供计数、连接列表与关闭、规则集状态与立即更新、DNS 查询、临时日志级别；`ssp route trace` 显示一个目的地址依次命中哪些规则；`ssp config` 查改配置并保留注释，`ssp probe`、`ssp doctor` 像客户端一样自检；命令都可加 `--json`。附带 systemd 单元，含完整的沙箱加固。
- **实现**：tokio 单线程运行时；协议核心（`ss2022`）与路由（`ssp-route`）是不做 IO 的独立 crate；`unsafe` 只出现在 `ssp-net`。测试包括 fuzz、proptest、从 shadowsocks-rust 抓下来的已知答案向量，以及与 shadowsocks-rust 的双向互通测试。

不做：chacha20 方法、SIP023 多用户、UDP over TCP、多路复用、代理出站。

## 平台

只支持 Linux。发布的二进制是 x86_64 静态 musl 程序，编译目标 `x86-64-v3`（AVX2、BMI2、AES-NI；Intel Haswell、AMD Zen 及之后）。更老的 CPU 请从源码构建。

## 安装

### 预编译二进制

从 [Releases](https://github.com/stqfdyr/ss-p/releases) 下载 `ssp-<标签>-x86_64-unknown-linux-musl.tar.gz`（标签形如 `v0.1.0`），核对校验和与构建来源证明后解开，同名目录里是 `ssp`、`config.toml`、`ssp.service`、`LICENSE` 与 `README.md`：

```sh
sha256sum -c ssp-<标签>-x86_64-unknown-linux-musl.tar.gz.sha256
gh attestation verify ssp-<标签>-x86_64-unknown-linux-musl.tar.gz --repo stqfdyr/ss-p
tar -xzf ssp-<标签>-x86_64-unknown-linux-musl.tar.gz && cd ssp-<标签>-x86_64-unknown-linux-musl
```

### 从源码构建

工具链版本由 `rust-toolchain.toml` 固定，rustup 会自动安装。

```sh
# 与发布版相同：静态 musl、x86-64-v3（Debian/Ubuntu 需先装 musl-tools）
cargo build --release --locked --target x86_64-unknown-linux-musl -p ssp

# 按本机构建，不限 CPU 指令集
cargo build --release --locked -p ssp
```

产物在 `target/<目标>/release/ssp` 或 `target/release/ssp`。

## 快速开始

```sh
ssp generate psk > psk && chmod 600 psk   # 默认 2022-blake3-aes-128-gcm
```

`config.toml`：

```toml
listen = ["[::]:8388"]           # 每个地址同时服务 TCP 与 UDP；IPv6 地址只收 IPv6，要 IPv4 另写 "0.0.0.0:8388"
method = "2022-blake3-aes-128-gcm"
psk_file = "psk"                 # 或 psk = "<base64>"；相对路径相对于配置文件
```

```sh
ssp check -c config.toml
ssp run -c config.toml
```

完整的示例配置见 [`dist/config.toml`](dist/config.toml)。配置里出现不认识的键会直接报错。

### systemd

[`dist/ssp.service`](dist/ssp.service) 以 `DynamicUser` 运行。配置文件要让服务用户能读（0644）；PSK 只给 root 读（0600），由 `LoadCredential` 交给服务，所以配置里写 `psk_file = "/run/credentials/ssp.service/psk"`。[`dist/config.toml`](dist/config.toml) 已按这个写好。

```sh
install -m 755 ssp /usr/local/bin/ssp
install -d -m 755 /etc/ssp
install -m 644 config.toml /etc/ssp/config.toml   # 以 dist/config.toml 为底
(umask 077 && ssp generate psk > /etc/ssp/psk)
install -m 644 ssp.service /etc/systemd/system/ssp.service
systemctl daemon-reload && systemctl enable --now ssp
```

单元用 `MemoryMax=50%` 给整个服务设了内存上限，超出时只杀 ssp 并由 systemd 重启，不波及同机的其他服务；机器只跑 ssp 时可以用 drop-in 调高。每条 TCP 连接的用户态缓冲最多约 147 KB，`limits.max_connections` 默认的 4096 条全部满载约 600 MB，另有内核的 socket 缓冲，内存小的机器按内存调低 `max_connections`。

`systemctl reload ssp` 重读配置；配置有错时 reload 失败，原因在 journal 里，运行中的服务不受影响。

## 命令

```
ssp run                       运行；SIGHUP 或 ssp reload 重载配置
ssp check                     校验配置，列出警告
ssp format [-w]               统一配置的排版，保留注释；-w 写回文件
ssp config show [--live|--reveal]
                              全部生效值，默认值补全并标出（规则集条目照文件），
                              PSK 只显示哈希，--reveal 显示文件里的明文
ssp config get [--live|--reveal] <键>
                              一个值，如 tcp.idle_timeout、route.rules[0].action
ssp config set [--reload] <键> <值>
ssp config unset [--reload] <键>
                              改配置文件，保留注释；改完整份校验通过才写回，
                              --reload 顺带让运行中的服务重载；值写 - 时从
                              管道读，PSK 不必出现在命令行上
ssp config diff               运行中的配置与文件的差异，即重载会改什么；按写法
                              逐键比较，不比较 psk_file 与本地规则集文件的内容
ssp reload                    让运行中的服务重载：全换或全不换
ssp status                    运行中服务的计数与生效的配置
ssp conns [--tcp|--udp] [--peer ip] [--target 文本] [--cc 算法]
      [--sort id|age|traffic] [--limit n]
                              当前连接与 UDP 会话；TCP 连接的 cc= 是内核往客户端
                              发数据用的拥塞控制算法（系统默认，或路由 congctl
                              指定的，如 brutal），status 里有按算法的计数
ssp conns close <id>... | --peer ip
                              按 ID 关闭，或关掉一个客户端的全部
ssp route trace [--live] [--udp] [--source ip:port]
      [--sniff tls|http|quic[:domain]] <ip:port|domain:port>
                              一个目的地址依次经过的规则，以及 TCP 的拨号
                              地址或 UDP 的发送地址。默认不经运行中的服务端：
                              规则集用磁盘上的文件，远程规则集用上次下载的缓存，
                              DNS 照样查配置里的服务器；--live 在运行中的服务端
                              里走，用的是生效中的规则、规则集与 DNS 缓存
ssp rule-set status           运行中的规则集：来源、条数、上次与下次检查
ssp rule-set update [tag]...  立即下载远程规则集、重读本地规则集，等结果
ssp rule-set compile [-o out.srs] <source.json>
ssp rule-set decompile [-o out.json] <binary.srs>
ssp rule-set match [-f source|binary] <rule-set> <domain|ip>
ssp dns lookup [-4|-6] <name> 经运行中服务端的解析器与缓存查一个名字
ssp dns flush                 清空运行中服务端的 DNS 缓存
ssp log level [level]         查看日志级别，或临时改到下次重载
ssp log stats [--every 1h]    按时段汇总 stats 行：新接入、流量、并发峰值、拒绝、启动次数
ssp log top [--by host|target|peer|rule|action|remote|end|error]
      [--sort count|bytes|failed] [--udp] [-n 20]
                              访问记录按一项分组排名，带次数、失败数与流量
ssp log conns [--host 文本] [--peer ip] [--rule n|final] [--end 原因,...]
      [--failed] [--id n] [--udp] [-n 50]
                              符合条件的访问记录，取最后 n 条，按时间先后
ssp log errors                warn 与 error 按消息分组，次数多的在前
                              （这四个读日志而非运行中的服务，见「日志 · 分析」）
ssp probe [--tcp|--udp] [--server ip:port] [--target ip:port] [--name 名字] [--timeout 秒]
                              用配置里的 PSK 像客户端一样连本机服务，经它发一个
                              DNS 查询，报 TCP 与 UDP 各自通不通、耗时多少
ssp doctor [--no-probe]       逐项检查：配置、PSK 文件权限、运行中的服务、它跑的是不是
                              这份文件、规则集、DNS、探测
ssp share --host 地址 [--port n] [--tag 名字] [--reveal]
                              客户端导入用的 ss:// 链接（SIP002）；不加 --reveal 时 PSK 打码；
                              端口默认取第一个监听地址的
ssp generate psk [METHOD]     生成随机 PSK
ssp version
ssp commands                  列出全部命令与参数
```

- 配置文件用 `-c` 指定，默认取环境变量 `SSP_CONFIG`（为空同未设），再默认 `/etc/ssp/config.toml`。连运行中服务的命令也可以用 `-s <socket>` 直接指定控制 socket，它优先于配置文件。
- `ssp help <命令>` 看单个命令的说明；`ssp commands --json` 给出全部命令、参数、默认值与可选值，供脚本使用。
- 加 `--json` 时结果是 stdout 上的一个 JSON 对象，出错时也是：`{"error":{"kind":"…","message":"…"}}`；`conns close` 部分失败时错误里另有 `closed`、`unknown`。帮助只出文本。
- 退出码：0 成功，1 失败，2 用法错误，3 连不上运行中的服务；读 stdout 的一方先走了（`ssp conns | head`）时安静退出，退出码 141，同被 SIGPIPE 结束。

连运行中服务的命令（`reload`、`status`、`conns`、`rule-set status|update`、`dns`、`log level`、`config diff`、`config show|get --live`、`route trace --live`）需要在配置里开启控制 socket，没有它时 `doctor` 的服务一项记 warn：

```toml
[control]
socket = "/run/ssp/control.sock"
```

## 配置

| 段 | 内容 |
|---|---|
| 顶层 | `listen`、`method`、`psk` 或 `psk_file` |
| `[tcp]` | 握手超时、失败握手的保持时长（`reject_hold`）、连接超时、Happy Eyeballs 间隔、keepalive、空闲与半关闭超时、入站与出站 TCP Fast Open（`fast_open`、`fast_open_connect`） |
| `[udp]` | 开关、出站 socket 的空闲超时 |
| `[limits]` | 最大 TCP 连接数、最大 UDP 会话数、重放池容量 |
| `[dns]` | 上游服务器（默认读 `/etc/resolv.conf`）、超时、地址族策略、TTL 上下限、负缓存、stale、缓存大小 |
| `[log]` | 级别、格式（`text` 或 `json`）、访问记录开关（`access`），见「日志」 |
| `[control]` | 控制 socket 路径 |
| `[route]` | `rules`、`rule_set`、`final`、`block_private`、`cache_dir` |

时长用 Go 的写法，如 `300ms`、`1.5s`、`10s`、`1h30m`，单写 `0` 表示零。路由规则的写法与 sing-box 的 `route.rules` 相同（TOML 表示），出站只有 `direct` 和 `block`。与 sing-box 不同的地方：域名条目（`domain`、`domain_suffix`、`domain_keyword`）不分大小写，sing-box 只认小写写法的条目；目的域名与 `domain`、`domain_suffix` 条目都去掉结尾的点再比（`a.test.` 与 `a.test` 是同一个主机，sing-box 原样比），`domain_keyword` 保留结尾的点、对去掉结尾点的名字做子串匹配（以点结尾的关键字只在名字中间命中）；`domain_regex` 对小写、去掉结尾的点的名字匹配（sing-box 保留那个点）；动作里的 `override_port = 0` 与为 0 的 `udp_timeout`、`timeout` 报错（sing-box 当作没写，这里省略即用默认值），`fallback_delay = "0"` 表示不等待、各地址同时连；目标端口是服务端先说话或非 TLS/HTTP 握手协议（21、22、25、110、143、587、3306）时，TCP 连接不嗅探。

```toml
[route]
cache_dir = "/var/lib/ssp/rule-sets"

[[route.rules]]
action = "sniff"

[[route.rules]]
rule_set = "ads"
action = "reject"

[[route.rules]]
domain_suffix = ["example.com"]
outbound = "block"

[[route.rule_set]]
tag = "ads"
type = "remote"                  # 或 "local"，配 path；或 "inline"，配 rules
url = "https://example.com/ads.srs"
update_interval = "24h"
```

一个规则集（JSON、`.srs` 或 inline）最多 4096 条规则、100 万个列表条目（域名、关键字、IP 段、端口等，字符串合计 16 MiB）、8 条带 `domain_regex` 的规则（模式合计 16 KiB）；JSON 源与 `.srs` 解压后各不超过 16 MiB，JSON 还在解析前限制对象数（8193）与值的个数（1 262 144）。超出的整份拒绝，继续用上一份。

## 日志

日志写到 stderr，每个事件一行。`format = "text"`（默认）是 logfmt：`时间 级别 消息 键=值...`，值含空格、引号、`=` 或不可见字符时加双引号并转义；消息以引号开头或含 `=`、不可见字符时同样加引号；控制字符、零宽与双向控制等格式字符写成 `\n`、`\u{202e}` 这样的转义，一个事件不会跨行，也不会显示成别的样子；`format = "json"` 每行一个对象，键为 `time`、`level`、`msg` 加各字段，数字不加引号。在 systemd 下（stderr 是 journal）文本行不带时间，每行带 syslog 优先级，`journalctl -p warning` 可按级别筛；JSON 行保留 `time`。级别、格式、访问记录随重载生效。

字段名与取值是稳定接口。时长以毫秒计（`_ms`），流量以字节计，`up` 是客户端发往目的地的载荷，`down` 是回程。

**统计**：每 10 分钟一行 `stats`（info），什么都没开着、什么都没发生时不打；停机时最后不满 10 分钟的那段不打。

| 字段 | 含义 |
|---|---|
| `interval_s` | 统计间隔 |
| `tcp_open`、`udp_open` | 当前的 TCP 连接（含握手中与被拒后保持中的）与 UDP 会话 |
| `tcp_new`、`udp_new` | 本间隔接入的 TCP 连接（含探测）与新建的 UDP 会话 |
| `up`、`down` | 本间隔的流量 |
| `tcp_rejected`、`udp_rejected` | 本间隔被拒的握手与包，按原因计数，如 `"auth=2 timeout=1"`；没有时为 `none` |
| `rss` | 常驻内存 |

**访问记录**：`access = true` 时记在 info，否则记在 debug（`ssp log level debug` 临时可见）。记录里有客户端地址与目的地，默认关闭。

`tcp closed`：每条通过认证的 TCP 连接结束时一行，无论怎样结束（含 `ssp conns close` 与停机）。未通过认证的连接只计入 `tcp_rejected`。

| 字段 | 含义 |
|---|---|
| `id` | 与 `ssp conns` 的 ID 相同；TCP 与 UDP 共用一个序列 |
| `peer` | 客户端地址 |
| `target` | 客户端请求的目的地 |
| `protocol`、`sniffed` | 嗅探到的协议（`tls`、`http`）与主机名；没嗅探到时没有 |
| `rule` | 决定去向的规则在 `route.rules` 中的下标，或 `final`，与 `ssp route trace` 一致；JSON 中是字符串 |
| `action` | `direct`、`block`、`reject`、`drop`，`resolve` 失败时为 `unresolved` |
| `remote` | 实际连上的地址 |
| `connect_ms` | 从路由定下到连上目的地（或放弃）的用时；含连接时的 DNS，不含 `resolve` 规则的查询 |
| `up`、`down`、`duration_ms` | 流量与时长（自接入起） |
| `end` | `eof` 两个方向都正常结束；`idle` 空闲或半关闭超时；`rule` 被规则拦下；`dial` 目的地不可达（DNS 或连接失败）；`error` 中继中出错；`aborted` 被关闭或停机 |
| `error` | `dial`、`error` 时的原因 |

`udp routed`：UDP 会话第一次发往一个目的地时一行（会话只记住最近的 8 个目的地，被挤出的再发时重记）。字段 `id`、`peer`、`target`、`protocol`、`sniffed`（`quic`）、`rule`、`action`、`remote`；去向是 `direct`（或 `resolve`）却查不到可用地址时（DNS 失败，或地址都被禁止、族不对），`error` 给出原因；之后的发送失败只记在 debug。

`udp closed`：UDP 会话结束时一行。字段 `id`、`peer`（客户端最后使用的地址）、`session`（客户端会话 ID）、`destinations`（`udp routed` 的次数）、`up`、`down`、`duration_ms`、`end`：`idle`（客户端沉默超过 61 秒且出站 socket 空闲）、`evicted`（达到 `max_udp_sessions` 时让位）、`closed`（`ssp conns close`）、`listener`（重载关闭了它的监听地址）、`stopped`。

```text
2026-12-08T01:00:00.123456Z INFO tcp closed id=1 peer=192.0.2.7:51000 target=example.com:443 protocol=tls sniffed=example.com rule=final action=direct remote=93.184.215.14:443 connect_ms=12 up=1830 down=48211 duration_ms=5230 end=eof
```

### 分析

`ssp log stats|top|conns|errors` 读日志作答，不连运行中的服务。默认经 `journalctl --unit ssp --output json` 读本机 journal（`--unit` 换单元）；`--file` 读文件，`-` 为 stdin，文件可以是 ssp 写的行（两种格式可混在一起），也可以是 `journalctl --output json` 的输出（要带 `--all`，否则超过 4 KiB 的消息是 null、读不到），所以别处的日志能拿回来看：

```sh
ssh host journalctl -u ssp -o json --all --since -24h | ssp log top --by peer --file -
```

`--since`、`--until` 接一段时长（`30m`、`24h`，从现在往前）或 UTC 时间（`2026-12-08T01:00`），区间含头不含尾；给了区间时，没有时间的行（journald 下写的文本行另存成文件时就没有）不算在内。`--every` 取整秒。输出里的时间都是 UTC，文本输出里的控制字符与不可见字符写成转义。journalctl 自己的提示（如当前用户读不了系统 journal）照原样出现在 stderr。加 `--json` 时结果是一个对象：`stats` 为 `rows` 与 `total`，`top` 为 `rows`，`conns` 为 `records`（各记录的字段同上，另加 `time`，Unix 秒），`errors` 为 `problems`。

- `stats` 用带时间的 `stats` 行与启动时的 `serving` 行，访问记录关着也有；每行 `stats` 算进它写下的时刻（所述 10 分钟的末尾）所在的时段；`tcp_open`、`udp_open`、`rss` 取时段内的最大值。
- `top`、`conns` 用访问记录，要 `access = true`。`--host` 比对主机名部分（不含端口）。`udp routed` 没有流量与 `end`，`--udp` 不收 `--sort bytes`、`--by end`、`--end`。`top --by host` 取嗅探到的主机名，没有时取请求的主机；失败指 TCP 的 `end` 为 `dial` 或 `error`，UDP 的 `direct` 发不出去。
- `errors` 包括 journal 里不是 ssp 写的行（如进程退出前打到 stderr 的错误），按 journal 的优先级算级别。

## 开发

```sh
cargo xtask ci [步骤...]         # fmt、clippy（pedantic，警告即错误）、test、deny、machete
cargo xtask fuzz [秒数] [-j 并发] # 全部 fuzz 目标并发运行，之后精简 fuzz/corpus（不增覆盖的输入删除）；需要 nightly 与 cargo-fuzz
cargo xtask interop <目录>        # 与 <目录> 下的 shadowsocks-rust ssserver、sslocal 互通
```

`cargo xtask ci` 需要 `cargo-deny` 和 `cargo-machete`；装了 `cargo-nextest` 时用它跑测试。也可以只跑其中几步，如 `cargo xtask ci fmt clippy`。贡献方式见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全问题见 [SECURITY.md](SECURITY.md)。

## 致谢

协议行为以 SIP022 规范为准；实现时参照了 [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) 和 [sing-box](https://github.com/SagerNet/sing-box)。ss-p 读写 sing-box 的规则与规则集格式，但与 sing-box 项目没有关联，也未经其认可。

## 许可证

[GPL-3.0-or-later](LICENSE)。
