# 拒绝连接（reject）

配置范本：[config.yaml](../../config.yaml)（设计草稿：[config.yaml](config.yaml)）　出站模式：[mode.md](mode.md)　连接表：[connections.md](connections.md)

路由规则命中后不交给出站，而是拒绝这条连接（UDP 是这个 flow）。用来拦广告、上报。（禁 QUIC 让浏览器回落到 TCP 要等以后有按 TCP/UDP 区分的匹配条件：现在写 `port: 443` 会连 TCP 的 443 一起拒绝。）

---

## 1. 别人怎么做

| | sing-box | mihomo |
|---|---|---|
| 写法 | 规则动作 `action: reject`，`method: default / drop / reply` | 两个特殊出站 `REJECT`、`REJECT-DROP`（还有 `PASS`：跳过这条规则） |
| TCP | TUN 下首包就能判定时在 SYN 上判：`default` 回 RST，`drop` 吞掉 SYN；socks 回失败（`0x01`） | 先回 socks 成功，再立即 EOF；`REJECT-DROP` 只在 `ReadBuffer` 这条读路径上睡 60 秒再 EOF |
| UDP | TUN 下 `default` 回 ICMP 端口不可达，`drop` 吞包；别的入站没有回包 | 两种都是写成功、读 EOF，客户端只看到没有回包 |
| 防重试 | 同一条规则 30 秒内超过 50 次，`default` 自动变成 `drop`（`no_drop` 关掉） | 无 |
| `reply` | 只用于 ICMP Echo（ping 收到回复） | 无 |

**为什么要有 drop。** 有的应用收到明确的失败（RST、端口不可达）会马上重连，一秒几十次。静默不回应，让客户端自己按超时、退避来，重试的节奏就慢下来了。

## 2. 写法

```yaml
route:
  rules:
    - match: { domain: "+.ads.example" }
      action: reject              # 尽快告诉客户端"被拒绝了"
    - match: { domain: "+.telemetry.example" }
      action: reject
      reject: drop                # 不回应，让客户端自己超时
```

- `reject` 只能和 `action: reject` 一起写，取值 `default`（不写就是它）、`drop`。
- 和 `action: hijack-dns` 一样是终点，不能和 `outbound`、`override` 写在同一条（先改写再拒绝没有意义，要的话拆成两条）。
- `final`、分组成员、DNS 的 detour 这些位置只能引用出站，不能写动作（出站本身叫 `reject` 是可以的）。

**不做（以后再说）**：TUN 的 ICMP（ping）走规则和拒绝见 [icmp.md](icmp.md)；自动 reject→drop 和 `no-drop`（下面的等待上限、ICMP 限频已经管住了资源和发包量，不需要让一条规则因为别的客户端的命中次数临时改变语义）；ICMP Echo 的 `reply`（TUN 现在不处理 ICMP）；DNS 分流表的本地拒绝应答（第 7 节）。

## 3. 和别的规则、出站模式的关系

规则照旧从上往下，**第一条终点决定结果**。reject 前面的 `override` 照常改写目标，reject 按新目标判；前面的 `hijack-dns` 先命中就是劫持，reject 在前面就是拒绝。TUN 的 `system-dns`（UDP 直接交给 DNS，TCP 是最前面的内置规则）总是在用户规则之前，所以在规则里拒绝某个域名，挡不住系统 DNS 回答对它的查询。

**全局、直连模式下 reject 不生效**，和"交给出站"一样换成模式的出站（[mode.md](mode.md) 第 2 节）：

| 命中 | `rule` | `global` / `direct` |
|---|---|---|
| `outbound` | 交给它 | 交给模式的出站，结束 |
| `action: reject`（含 `drop`） | 拒绝，结束 | 交给模式的出站，结束 |
| `action: hijack-dns` | 劫持 | 劫持 |
| 只写 `override` | 改写后继续 | 改写后继续 |

理由：切到全局、直连通常是"规则有问题，先绕开"的排障手段，误伤的拦截也该能绕开（mihomo 全局模式整张表都跳过；sing-box 常见的写法把 `clash_mode` 规则放在最前，效果一样）。另一个好处是强制模式只扫前缀不变：reject 和 forward 一样不延长前缀，以后很长的广告规则列表放在最后，也不会让强制模式为了中间的 `ip-cidr` 在本地解析。代价是**切到全局、直连后，规则里的安全拦截（禁 QUIC、禁上报）也失效**。

注意是"换成模式的出站"而不是"跳过这条规则"：同一个目标先命中 reject、后面还有一条 `hijack-dns` 时，强制模式交给模式出站，不会掉进后面的劫持（和 forward 的规则一样）。

## 4. 客户端看到什么

| 入站 | `default` | `drop` |
|---|---|---|
| socks5 CONNECT | 回复 `0x02`（规则不允许，RFC 1928），然后关闭 | 不回复，等到上限后关闭 |
| socks5 UDP | 关联照常；被拒的目标没有回包，同一个关联里别的目标不受影响（协议没有逐包的失败回复） | 同左 |
| direct TCP | RST（零 linger 关闭） | 等到上限后关闭 |
| direct UDP | 没有回包（普通 socket 上没法回 ICMP） | 同左 |
| TUN TCP | 在 SYN 上就回 RST，客户端的 `connect()` 直接失败（见下） | 吞掉 SYN，客户端重传到自己超时；不占 TCP 名额，不用等待上限 |
| TUN UDP | ICMP 端口不可达（IPv4 type 3 code 3，IPv6 type 1 code 4），见第 5 节 | 丢包 |

**TUN 的 TCP 在 SYN 上判**（`inbound/tun/judge.rs`）。新连接的 SYN 先路由，再决定交给系统协议栈还是拒绝：
- 路由的 future 先就地 poll 一次，不用等 DNS 的当场判完；要等的把 SYN 暂存（个数、字节都有上限），判完再处理，期间重传的 SYN 换掉暂存的，不重新路由。
- `default` 回 RST|ACK（序号 0，确认 SYN 的序号 + 数据长度 + 1），`drop` 吞掉。被拒绝的连接记一段时间（`default` 3 秒，`drop` 75 秒：客户端重传 SYN 大约这么久），按 SYN 的初始序号认：一样的是重传，不重新路由、不重复计数（`default` 每秒最多再回一个 RST）；不一样的是新连接，重新判、重新计。模式变了、fake-ip 的映射回收了就不算数。
- 交给出站的：改写 SYN 交给系统栈，路由结果放进交接表，accept 后直接拨号（不再路由、不再选节点）；最多等 5 秒，客户端 RST 了就提前清掉。accept 时结果已经过期的连接回 RST。
- 路由失败也回 RST（以前是握手成功后马上断开）。
- TCP 名额（`tcp-connections`）满了的时候 SYN 直接丢，不路由。
- 统计口径：`route_rejects` 按握手尝试算（同一个 ISN 的重传不重复算）；连接表的记录从第一个 SYN 开始。

socks5、direct 入站的连接还是 accept 之后才路由，拒绝时的行为见上表（握手之后）。

**TCP drop 的等待。** 等待期间 socket、fd、系统缓冲都真实存在，所以：

- 继续占着 `tcp-connections` 的名额；
- 从判决起最多等 **30 秒**，收到数据不续期；宿主关闭这条连接、换网、内核停止都提前结束。截止时间和换网通知在判决时就定下，入站在 connect 和 serve 之间耽搁的时间也算在里面；
- 宿主的关闭受理了（`close` 返回 true）就记 `closed`，即使同时客户端关了、等到了上限；
- 读客户端只是为了发现它走了：读到 EOF（包括客户端只关了写方向）或出错就结束等待；读出的数据丢掉、不算流量，最多读 64 KiB，之后不再读（不一直打开接收窗口白耗带宽），只等上限或被关闭；
- 同时等待的连接另有上限：`tcp-connections / 8`，限制在 1 到 32 之间（iOS 默认 24，桌面 32），不加配置项。满了这条连接**改按 `default` 立即拒绝**（socks5 回 `0x02`，裸 TCP 回 RST），计一次 `tcp_drop_wait_rejects`。在 connect 阶段就定下实际方法，入站据此回复；代价是过载时客户端可能恢复快速重试。连接表的 `chain` 仍是规则写的 `reject(drop)`。
- `tcp-connections` 本身满了时连接还没路由，照旧接受后马上关闭，不保证回 `0x02`。不设这个上限的话，iOS 默认 192 个名额，每秒约 7 条命中 drop 的连接就能把名额长期占满；而 `default` 判完就还名额，同样的速率几乎不占。

## 5. TUN 的 ICMP 端口不可达

ICMP 要引用触发它的原包（IPv4 至少 IP 头 + 8 字节，RFC 1812 4.3.2.3；IPv6 在 1280 字节内尽量多，RFC 4443 2.4），接收方按引用里的地址、协议、端口找到对应的 socket。

- **引用真实的包头，不重造。** 用四元组重造的头，长度、校验和、ID、TTL 都和原包不一样。TUN 提交 UDP 包时，把 IP 头到 UDP 头末尾的原始字节放进 `Held` 已有的 64 字节前置空位（普通 IPv4 是 28 字节，IPv6 是 48 字节），载荷还是只有一份。出站加包头时会覆盖这块空位，但那是路由之后的事；决定拒绝时第一个包还没交给出站。
- **放不下就不回 ICMP，照样拒绝。** 包头超过 64 字节（IPv4 选项、IPv6 扩展头）、重组出来的包（没有原来的首片）、源地址或目标地址不适合回应（未指定、组播、广播、环回、IPv4 映射的 IPv6 地址，客户端地址是网卡网段的定向广播）时，只丢包。没回成的不占这个目标每秒一次的额度：同一个目标下一个能引用的包照样回。
- 排队等 TUN 发出时，原包就地截到引用得上的部分（最多 1184 字节载荷），多余的预算马上还回去（不另外申请，预算用完时也回得出去）；回包队列满了就不回，和普通回包一样记 `udp_reply_queue_rejects`。
- 引用的是**客户端看到的**原包：fake-ip、`override` 之前的地址，ICMP 的源地址也是客户端原来的目标。
- 总长限制：IPv4 576 字节，IPv6 1280 字节，载荷截断。
- **限频**：每个映射里同一个目标每秒最多一个；整块网卡（一个 UDP 会话）每秒最多 64 个，超出的不回（只丢包）。轮换源端口、目标的客户端绕不开后一条。两条都在占用回包队列之前检查，没回成的不占那个目标的额度。

ICMP 只是提示：应用能不能看到错误取决于系统和 socket 用法（connected UDP 一般能收到 `ECONNREFUSED`，Windows 上可能是 `WSAECONNRESET`）。

## 6. UDP：被拒的目标记 10 秒

UDP 现在路由失败会删掉 flow，下一个包重新路由。拒绝也这样的话，客户端每重传一次就路由一次、记一条连接、打一行日志。所以：

- 判决是异步回来的：只有结果还对应当前的 flow（同一个目标、同一个 flow 编号，见 `mapping.rs`）时才生效，旧结果不影响同一个目标重建的 flow。
- 判决后马上删掉 flow、还 flow 名额，攒着的包丢掉（`default` 用第一个包回一次 ICMP）；连接表这一条立即结束（`reason: rejected`）。
- 每个映射记最多 **32 个**被拒的原目标（flow 的 key：fake-ip、override 之前），从判决起 **10 秒**，命中不续期，满了淘汰最早记的。只记目标、方法、到期时间、上次回 ICMP 的时间和 fake-ip 的 lease，不记包、不占通道、不占 flow 名额。
- 同一个来源再发往记着的目标的包直接丢，不路由、不记连接、不打日志、不计数。TUN 上 `default` 时按限频回 ICMP，引用的是这次的包；每秒一个的保证只在这一项还记着时成立，被淘汰后重新判决的由网卡的总限频兜底。
- 失效：到期；fake-ip 的映射被回收了；现在是全局、直连模式（读一下当前模式，不等 10 秒，下一个包就按模式重新路由）。
- 只记明确的拒绝。路由超时、名额不够、没有映射的假 IP 还是原来的处理（删 flow，下一个包重来）。
- 随映射一起结束，不为了凑满 10 秒延长映射。

## 7. 连接表、日志、统计

- `chain` 是 `["reject"]` 或 `["reject(drop)"]`（和 `hijack-dns` 一样是动作的名字），`rule` 是命中的规则。
- 新的结束原因 `rejected`，`error` 为空。立即拒绝的从 `connecting` 直接到 `closed`；TCP drop 等待期间是 `connecting`，可以关闭，自然结束是 `rejected`，被宿主关闭、换网、停止时是相应的原因。
- 字节 `0 / 0`，UDP 的下行也写 0（已知是 0，不是未知），socks 回复、RST、ICMP、丢掉的包都不算。
- 路由日志照旧一行，出站写 `reject` / `reject(drop)`。
- 统计（`Stats`）：`route_rejects` 是执行了的策略拒绝的次数（TCP 按连接；UDP 按映射接受的判决，迟到作废的、缓存命中的不算），`route_drops` 是其中命中 `drop` 规则的次数（等待名额满、改成立即拒绝的也算，`tcp_drop_wait_rejects` 是其中回退的次数）；`tcp_drop_wait_rejects` 和其他名额满一样记在 `rejects.rs`，限频告警。策略拒绝不告警：那是用户自己的配置，不是内核容量不够。

**以后：DNS 分流表的本地应答。** 流量规则看到的是连接目标，挡不住 DNS 查询本身。以后在 `dns.rules` 加一个和 `server` 互斥的本地应答（`NXDOMAIN` / 空应答 / `REFUSED`），只用于 `purpose: client`，在选上游、发假 IP 之前执行。

## 8. 边界

- 拒绝的是**客户端发起的**新连接、新 flow，不是双向包过滤：UDP 共用通道时没联系过的地址发来的包照样交给客户端（EIF）。
- 域名规则对纯 IP 的连接只能靠 fake-ip 换回的域名、real-ip 的提示（CDN 共用 IP 时提示可能是别的域名，会误伤）；没有提示时只能按 IP、端口、入站拒绝。
