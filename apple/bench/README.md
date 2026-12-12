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
| `bench/analyze.py` | 按时间对齐两份文件，算每一步的 CPU%、mW、footprint 和名额峰值 |
| `tests/footprint.rs` | 桌面系统上用计数分配器测每单位资源的堆字节数（`cargo test --release --test footprint -- --ignored --nocapture --test-threads 1`；下面的数字是 macOS 上测的） |

Bench 构建里 `perf.json`、`bench.json` 不存在时这些代码也什么都不做。

`stats.jsonl` 每行：`{"t": Unix 毫秒, "pid": 扩展进程, "kernel": scepter_stats 的结果, "process": 进程指标}`，读不到的进程指标是 null。

## 流量怎么走

iPhone 和 Mac 在同一个局域网。`bench.json` 的 `server` 写成 `<Mac 的 IP 用横线连>.sslip.io`（公共 DNS 把它解析成这个 IP）。
App 连这个域名时，系统 DNS 由 fake-ip 回答，连接假 IP 进入隧道，内核反查回域名、经上游解析成局域网 IP、按规则 direct 出去。
这和真实使用的路径一样。步骤里 `distinct: true` 时每个连接用不同的子域名（`bN.<server>`），各占一个假 IP 和一次上游解析。

步骤类型：`idle`、`download`/`upload`（`streams` 条连接各传 `bytes`）、`hold`（同时开着 `count` 条连接，收到服务器的 ok 才算通）、
`udp`（`count` 个 socket，各每秒 `pps` 个 `size` 字节的包，统计回显）、`dns`（查 `count` 个不同的域名，并发 `concurrency`）。

## 跑一轮

```sh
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
再加 `-novpn`（`-- -autobench -novpn`）时不连隧道，测同一网络不经过隧道的基线：没有 `stats.jsonl`，`analyze.py` 只输出 App 测到的结果。
有步骤超时时整轮作废（它的连接可能还在收发），`analyze.py` 把它标成作废，重启 App 后再测。
跑的时候手机要解锁、Scepter 留在前台（App 会关掉自动锁屏）。

## 注意

- 手机上别的 App 的流量也会进隧道，看 `idle` 步骤的基线。
- 每秒采样一次本身有少量开销（读 malloc zone、枚举线程、写文件），测耗电时把间隔调大。
- `task_energy` 是系统按 CPU 时间、频率估算的，不含无线电。整机耗电要用 Xcode 的 Power Profiler 对照。
- footprint 只算写过的页：大块分配（比如线程共用的 64 KiB 收包缓冲）如果只写过开头，只算写过的那几页（一页 16 KiB）。malloc 的 `heap_in_use` 是分配出去的总量，两者都要看。

## 实测结果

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
