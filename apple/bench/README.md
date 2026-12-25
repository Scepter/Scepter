# iOS 真机性能测试

测 Network Extension 进程在各种负载下的内存（`phys_footprint`）、CPU、耗电估计，以及内核各项名额（`limits`）的实际用量，
给 `apple/config-ios.yaml` 的 `limits` 定值用。

## 组成

压测代码只在 `Bench` 构建配置里编译（Swift 的 `BENCH` 条件，见 `apple/project.yml`），Debug、Release 里没有。
`Bench` 基于 Release（`-O`），内核静态库和平时一样是 release。

| 部分 | 作用 |
|---|---|
| `scepter_stats`（ffi，平时也有） | 内核计数：任务、TCP 连接、UDP 映射/flow/通道/缓冲、DNS 并发/缓存、fake-ip、反查，和各项名额满了被拒绝的累计次数；`packet_flow` 是包流的计数（输入暂停的次数和时长、输入队列峰值、交进来和写回的批数、包数） |
| `PacketTunnel/Bench/StatsSampler.swift` | 共享目录有 `perf.json` 时，按间隔把 `scepter_stats` 和进程指标追加到 `stats.jsonl`。`perf.json` 还可以用 `log` 改日志过滤规则 |
| `PacketTunnel/Bench/ProcessMetrics.swift` | 扩展进程的指标：`phys_footprint` 及峰值、离 jetsam 上限还剩多少、malloc 用量、CPU 时间（user/sys）、`task_energy`（系统估计的耗电，纳焦）、唤醒次数、线程数 |
| `Scepter/Bench/` | App 按 `bench.json` 依次产生流量（经过隧道），把每步的起止和结果写进 `bench-events.jsonl`；主界面上有手动开始的入口 |
| `bench/server.py` | Mac 上的压测服务器：TCP 下载/上传/长连接，UDP 回显 |
| `bench/analyze.py` | 按时间对齐两份文件，算每一步的 CPU%、mW、footprint、包流计数和名额峰值 |
| `tests/footprint.rs` | 桌面系统上用计数分配器测每单位资源的堆字节数（`cargo test --release --test footprint -- --ignored --nocapture --test-threads 1`；下面的数字是 macOS 上测的） |

Bench 构建里 `perf.json`、`bench.json` 不存在时这些代码也什么都不做。

`stats.jsonl` 每行记录 `t`（Unix 毫秒）、`pid`（扩展进程）、`reader`（读取 API）、`kernel`（`scepter_stats`）和 `process`（进程指标）。读不到的进程指标是 null。

## 流量怎么走

iPhone 和 Mac 在同一个局域网。`bench.json` 的 `server` 写成 `<Mac 的 IP 用横线连>.sslip.io`（公共 DNS 把它解析成这个 IP）。
App 连这个域名时，系统 DNS 由 fake-ip 回答，连接假 IP 进入隧道，内核反查回域名、经上游解析成局域网 IP、按规则 direct 出去。
这和真实使用的路径一样。步骤里 `distinct: true` 时每个连接用不同的子域名（`bN.<server>`），各占一个假 IP 和一次上游解析。

`reload` 步骤轮流换上 `configs` 里的配置（共享目录里的文件名）`count` 次，每次隔 `seconds` 秒，同时有 `streams` 条下载；每次的耗时、
旧连接通不通、更早的断没断各记一行。换的是 `config.yaml`，跑完要自己恢复。

配置用真实 IP 解析、又排除了局域网网段时，流量不进隧道：`server` 写一个测试地址（比如 198.51.100.7），配置里加规则改写到 Mac。
用采样里 `kernel.download` 核对流量真的经过了隧道。

步骤类型：`idle`、`download`/`upload`（`streams` 条连接各传 `bytes`）、`hold`（同时开着 `count` 条连接，收到服务器的 ok 才算通）、
`udp`（`count` 个 socket，各每秒 `pps` 个 `size` 字节的包，统计回显）、`dns`（查 `count` 个不同的域名，并发 `concurrency`）。

## 跑一轮

```sh
export PATH="/usr/bin:$PATH"
xcodebuild -project apple/Scepter.xcodeproj -scheme Scepter-Bench -derivedDataPath apple/build \
  -destination 'id=<UDID>' -allowProvisioningUpdates build
xcrun devicectl device install app --device <UDID> apple/build/Build/Products/Bench-iphoneos/Scepter.app
python3 apple/bench/server.py &                # Mac 上
# 推送配置、perf.json（{"interval": 1}）、bench.json 到 Library/Scepter/，清空上一轮的 stats.jsonl、bench-events.jsonl
xcrun devicectl device process launch --device <UDID> --terminate-existing com.zayrick.scepter -- -autobench
# 跑完（bench-events.jsonl 里出现 "done"）后拉回三份文件
python3 apple/bench/analyze.py <结果目录>
```

带 `-autobench` 启动时，App 先断开还连着的隧道，再连上、跑完计划、断开，所以每一轮应该是新的扩展进程（峰值从零算起）；
是不是真换了进程以 `stats.jsonl` 里的 `pid` 为准，`analyze.py` 发现一轮里换过进程会提示。
再加 `-novpn`（`-- -autobench -novpn`）时不连隧道，测同一网络不经过隧道的基线。App 直连 Mac 要允许本地网络访问，首次授权后重跑。这时没有扩展采样，`analyze.py` 只输出 App 测到的结果。
有步骤超时时整轮作废（它的连接可能还在收发），`analyze.py` 把它标成作废，重启 App 后再测。
跑的时候手机要解锁、Scepter 留在前台（App 会关掉自动锁屏）。

### 对比两种读法

只在 Bench 中用 `perf.json` 切换。A 用 `{"interval":1,"readPacketObjects":false}`，B 把 `false` 改成 `true`，
每次改完都重连。两种都经同一输入队列、FFI 和 `writePackets`，以采样里的 `reader` 核对。保持计划、MTU 和网络相同，按 A、B、B、A 跑。

`analyze.py <结果目录> --json` 的 `steps[].usage.packet_flow` 按和 CPU 相同的窗口计算，取开始前、结束后最近的采样。
每步之间留出至少一个采样间隔。批数、包数、非法包、暂停次数和毫秒数、写失败包数都取增量。
`input_packets_per_batch` 是入队包数除以提交批数（含恢复后重交），`write_packets_per_batch` 是写出包数除以回调次数。
没有批次时均值为 null。旧采样没有包流字段时整项为 null。
`queue_peak_packets` 和 `queue_peak_bytes` 是截至窗口末尾、从这轮内核启动算起的两个独立峰值，不能相减得到单步峰值。
要隔离某一步的峰值，用单步计划重启扩展。分析脚本的测试在仓库根目录运行 `python3 -B -m unittest discover -s apple/bench`。

## 注意

- 手机上别的 App 的流量也会进隧道，看 `idle` 步骤的基线。
- 每秒采样一次本身有少量开销（读 malloc zone、枚举线程、写文件），测耗电时把间隔调大。
- `task_energy` 是系统按 CPU 时间、频率估算的，不含无线电。整机耗电要用 Xcode 的 Power Profiler 对照。
- footprint 只算写过的页：大块分配（比如线程共用的 64 KiB 收包缓冲）如果只写过开头，只算写过的那几页（一页 16 KiB）。malloc 的 `heap_in_use` 是分配出去的总量，两者都要看。

## 公开包流实测（2026-12-13）

iPhone 15 Pro，iOS 27.2.1，Bench 优化构建，直连，MTU 4064。每轮的扩展进程不同。
GB 按 10⁹ 字节。用各轮同一步的算术平均，内存取各轮截至该步的 `phys_footprint` 进程峰值中的最大值。
能耗只计扩展的 `task_energy`。旧版只留有系统 CPU 范围，未记录对应方向、能耗和传输时的内存峰值。

| 路径、负载 | Mbit/s | user 秒/GB | sys 秒/GB | 总 CPU 秒/GB | J/GB | 峰值 MiB |
|---|---:|---:|---:|---:|---:|---:|
| 旧 utun fd，历史 Wi-Fi | 约 118 | — | 19–20 | — | — | — |
| A，限速下载 | 109 | 7.98 | 24.97 | 32.94 | 2.14 | 3.83 |
| B，限速下载 | 118 | 6.87 | 24.58 | 31.45 | 2.12 | 3.69 |
| A，Wi-Fi 下载 | 301 | 4.07 | 13.39 | 17.46 | 2.03 | 4.03 |
| B，Wi-Fi 下载 | 338 | 3.60 | 13.61 | 17.21 | 1.94 | 4.08 |
| A，Wi-Fi 上传 | 686 | 2.06 | 5.00 | 7.06 | 1.18 | 4.03 |
| B，Wi-Fi 上传 | 534 | 2.32 | 5.82 | 8.14 | 1.04 | 4.08 |
| A，手机回环下载 | 999 | 2.51 | 8.02 | 10.52 | 1.92 | 4.10 |
| B，手机回环下载 | 999 | 2.15 | 7.88 | 10.03 | 1.75 | 3.92 |
| A，手机回环上传 | 999 | 2.19 | 5.48 | 7.67 | 1.33 | 4.10 |
| B，手机回环上传 | 999 | 1.97 | 5.65 | 7.62 | 1.18 | 3.92 |

- Wi-Fi 用上面的域名路径，采样间隔 1 秒。先预热，再四流各 250 MB，下载、上传各 1 GB。每种读法两轮。另测不走 VPN 的基线，四流各 125 MB，下载 426、上传 711 Mbit/s。
- 限速下载每种读法另跑两轮。Mac 端按已写字节数和单调时钟限到 118 Mbit/s，每块 32 KiB，单流 400 MB。A 的系统 CPU 为 21.06、28.87 秒/GB，B 为 26.22、22.94 秒/GB。两者都高于历史范围。旧版受 Wi-Fi 本身限速，发包节奏可能不同，不能据此分离 API 的开销。
- A 在 Wi-Fi 限速下载时每次交进来约 3.4 包，四流下载约 5.1 包，上传约 15.4 包。吞吐变化时每 GB 的批数也在变，不能用高速组的低 CPU 成本推算旧速度下的收益。
- 为了固定到 1 Gbit/s，另用临时 Bench App 在手机回环地址监听，客户端连测试 IPv4 地址，进隧道后由路由规则改到本机监听。发送方按单调时钟每流 31.25 MB/s、每块 64 KiB，四流各 250 MB，采样间隔 0.5 秒。按 ABBA、BAAB 跑，实测每步 998–1000 Mbit/s。服务器也在手机上，表里只计扩展进程，不能用这组代表无线网络的速率或整机耗电。

在同速回环上，B（`readPacketObjects`）比 A（`readPackets`）的总 CPU 低约 4.7%（下载）、0.7%（上传），主要省在用户态。
系统 CPU 下载少 0.14 秒/GB，上传多 0.17 秒/GB。Wi-Fi 的吞吐波动较大，暂保留 `readPackets` 为默认。

**包流**。只合并表中正式传输步骤。包/批用总包数除以总批数，暂停列是总和，队列列取各轮截至该步的最大值。各组非法包、写失败均为 0。

| 路径 | 输入包/批 | 写回包/批 | 暂停次数 | 暂停 ms | 峰值包数 | 峰值字节 |
|---|---:|---:|---:|---:|---:|---:|
| A，Wi-Fi 下载 | 5.14 | 9.07 | 309 | 385 | 164 | 524220 |
| A，Wi-Fi 上传 | 15.36 | 12.58 | 693 | 737 | 164 | 524256 |
| B，Wi-Fi 下载 | 5.11 | 9.15 | 317 | 418 | 177 | 523588 |
| B，Wi-Fi 上传 | 11.69 | 12.03 | 680 | 742 | 177 | 524256 |
| A，手机回环下载 | 8.16 | 11.57 | 33 | 47 | 171 | 524092 |
| A，手机回环上传 | 11.08 | 10.30 | 154 | 297 | 171 | 524256 |
| B，手机回环下载 | 7.79 | 11.81 | 55 | 59 | 147 | 499924 |
| B，手机回环上传 | 11.37 | 10.46 | 124 | 147 | 523544 |

Wi-Fi 四流传输时峰值不到 192 包，按字节越过了 384 KiB 高水位。另测 WireGuard 时峰值 252 包、357840 字节，按包数触发了 20 次暂停，累计 133 ms。
两项均未超过上限（256 包、512 KiB），暂停后继续收发，表内 TCP 传输都收齐约定字节。这里的峰值只覆盖这几种负载，尚未同时打满连接和缓存名额。

## 旧路径实测（2026-11）

iPhone 15 Pro，2026-11，Wi-Fi 局域网（吞吐被 Wi-Fi 限在约 118 Mbps，比较时看每 GB 的 CPU 时间和耗电）。
`apple/config-ios.yaml` 的取值和设计文档里的取舍以这些数字为依据。

**单位成本**（真机 footprint 和 `tests/footprint.rs` 的堆计数）

| 项 | 成本 |
|---|---|
| 闲置时整个扩展 | 约 3 MiB |
| 一条转发中的 TCP 连接 | 约 20 KiB（两个方向各 8 KiB 转发缓冲） |
| 一个 UDP 映射 | 约 6 KiB |
| 一个映射加一个 direct 独占通道 | 约 8 KB；收包缓冲改成线程共用之前约 72 KB（每个通道一块 64 KiB） |
| 一条 fake-ip 映射 | 两三百字节（UDP 映射都回收后，每个域名残留约 224 字节堆，含 fake-ip 条目和会话表保留着的容量） |

**TUN 的 MTU**：每 GB 的系统 CPU 时间，1500 约 23–26 秒，4064 约 19–20 秒，9000 约 22–23 秒；9000 时多流 UDP 丢包也明显变多。

**路由只查需要的地址族、合并相同的查询**（100 条连接，`dns-inflight: 32`）：

- 每条连接一个全新的域名：改动前路由要等 A、AAAA 里慢的那个，中位数 1.3–3 秒；只查 A 以后约 0.6–1.6 秒。
- 100 条连接访问同一个新域名：改动前 200 个查询、最慢的约 1 秒；合并后 1 个查询，所有连接都在一次查询的时间（约 0.2–0.3 秒）内建好。
- `dns-inflight: 16` 时，100 个新域名的连接要排队 5 秒多。

**名额**

- `tcp-connections: 128` 在压测里被打满过，改成 192。
- TUN 的 `system-dns` 查询走普通 UDP 时每个查询占一个映射十秒，每秒四十几个查询就把 512 个映射占满；改成不建映射之后不再占。
- 名额满了逐包记 WARN 时，丢包阶段 sys CPU 62%，大半花在写日志上；改成限频汇总后日志不再是开销的大头。
