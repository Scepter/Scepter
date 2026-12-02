# ICMP（ping）和 TUN 的首包判决

状态：A1 已实现（`tunnel/echo.rs`、`outbound/ping.rs`；Windows 的 direct ping 还不支持，回不可达）；TUN 的 TCP 在 SYN 上路由、拒绝也已实现（`inbound/tun/judge.rs`，同步快路径 + 异步续判）。　相关：[reject.md](reject.md)　[endpoint.md](endpoint.md)　[tun.md](tun.md)　[mode.md](mode.md)

现在 TUN 收到 ICMP 直接丢掉（`inbound/tun/packet.rs` 只认 TCP、UDP），开了 `auto-route` 后 ping 不通。这篇让 ping（ICMP Echo）也走路由规则：出口能承载就真的发出去，不能就明确告诉客户端，规则也可以拒绝它。

ICMP 只会从 TUN 进来：socks5 只有 CONNECT 和 UDP ASSOCIATE，direct 入站只监听 TCP、UDP。以后的 endpoint 双向版（[endpoint.md](endpoint.md) B2）是第二个来源。

---

## 1. 别人怎么做

| | 做法 | 要注意的 |
|---|---|---|
| sing-box | 规则条件 `network: icmp`；TUN 的首包进 `PreMatch`，端口当成 0；选到能转发包的出口（direct 的 ping 端口、WireGuard、tailscale）就按 flow 转发 IP 包；`reject` 对 Echo 回主机/地址不可达，`drop` 静默，`reply` 在本地回 Echo Reply | 选到不支持 ICMP 的出口时可能落到底层栈**本地回答** Echo：ping 通不代表远端可达 |
| sing-tun | direct 的 ping：Darwin / iOS 用非特权 `SOCK_DGRAM` + `IPPROTO_ICMP`；Linux 先试 raw，没权限再试 datagram；Windows 用 raw IP listener。flow 按（源 IP、目标 IP、Echo ID）记，处理系统改写 Echo ID。空闲 10 秒、最多 1024 个是 sing-box 传给 direct ping 端口的参数 | 选中包级出口时，fake-ip 若没有预先解析好的同族地址会直接拒绝（要用户另配 `resolve` 动作）；"自动补查目标再转发"是 spectra 的做法 |
| mihomo | TUN 的 ICMP 不走代理规则：fake-ip、TUN 自己的网段、关了转发时本地假回答，其他直接从本机 ping | ping 结果和流量实际走哪里无关 |

**spectra 的承诺：转发的 Echo，只有收到远端真实的回复才告诉客户端成功。** 不在本地假回答（以后真要，作为一个显式的动作加，比如 `reject: reply`）。

## 2. 写法

```yaml
route:
  rules:
    - match: { network: icmp, domain: "+.quiet.example" }
      action: reject
      reject: drop
    - match: { network: icmp, ip-cidr: 192.0.2.0/24 }
      action: reject
    - match: { network: icmp }
      outbound: direct
    - match: { network: udp, port: 443 }     # 顺便：禁 QUIC 让浏览器回落到 TCP
      action: reject
  final: select
```

- **新的匹配条件 `network`**：`tcp`、`udp`、`icmp`，可以写列表。所有入站的 TCP、UDP 都能用，不只是 ICMP。先判 `network`，再判可能触发 DNS 的 `ip-cidr`。
- **`icmp` 第一版只指 Echo Request**（IPv4 type 8、IPv6 type 128，code 0）。Echo Reply 只交给已有的 flow；ND、RA、ICMP 错误报文都不当成新会话。A1 里客户端发来的、没有归属的错误报文可以丢掉；B1a 起，回程方向的错误报文（尤其 Fragmentation Needed、Packet Too Big）要按引用的原包查 flow 并换回地址（[endpoint.md](endpoint.md) 第 5 节）。
- **TUN 默认就路由 Echo，不加开关。** 今天是"没处理"，不是一个被依赖的行为；加开关的话，用户写的 `network: icmp` 规则可能根本没机会生效。升级后可见的变化：命中能用的 direct 时真能 ping 通；final 是代理时更快得到"不可达"而不是超时。想恢复静默，在规则模式下写 `{ match: { network: icmp }, action: reject, reject: drop }`。
- **ICMP 没有端口。** 路由给它的目标没有端口；写了 `port` 的规则不会命中 ICMP。`override: host:port`、`hijack-dns` 只作用于 TCP、UDP：没写 `network` 的这类规则遇到 ICMP 跳过整条；明确写了 `network: icmp` 再配它们，加载时报错。以后真有用例再设计只改地址的改写。

## 3. 结果

| 情况 | 客户端看到的 | 记账 |
|---|---|---|
| 交给能承载 Echo 的出口（direct、以后的 WireGuard），远端回复 | 真实的 Echo Reply（源地址、ID、序号都换回客户端发出时的样子） | 连接表一条，流量计 Echo 的数据 |
| 远端不回 | 超时（不编造不可达） | 空闲到期关闭 |
| `action: reject` | IPv4 type 3 code 1（主机不可达），IPv6 type 1 code 3（地址不可达） | `reason: rejected`，计入 `route_rejects` |
| `reject: drop` | 没有回应 | 同上，计入 `route_drops` |
| 选中的节点不支持 Echo（socks、trojan…） | 同 `reject`（主机/地址不可达） | `reason: error`，日志写出实际节点和"不支持 ICMP"，**不算**策略拒绝 |
| 平台不让发（没有权限、后端不可用） | 同上 | `reason: error`，写明原因 |

- **模式**沿用 [reject.md](reject.md) 第 3 节：`global` / `direct` 下 reject 和交给出站的终点都换成模式的出站。全局选中的是 socks 时 ping 得到不可达：**不偷偷改走 direct**，否则会从物理网卡访问用户指定走代理的目标。
- **分组**：每个新 flow 只 `pick` 一次，然后检查选到的节点能不能承载 Echo。
- 不可达报文复用 reject 的构包（引用原包，IPv4 576 / IPv6 1280 字节内），只是 type/code 不同。

## 4. flow

**一条记录是一次 ping 会话的一串 Echo。** key 是（入站、地址族、原源 IP、原目标 IP、Echo ID）；序号不进 key。以后 endpoint 来源再加对端身份，地址重叠的来源互不干扰。

- 第一个请求完成路由、选节点、解析目标，后面的请求复用；每个在途的请求另记序号和期限。
- 空闲 **10 秒**（客户端没有新的请求）结束。flow 数、在途请求数、排队字节都有上限，不能每个序号起一个任务。
- 换网、宿主关闭、内核停止时撤销在途请求，之后到的回复不再写回。
- **迟到的回复怎么认。** 线上的回复不带 spectra 的 flow 代次，只靠内部代次分不清同一来源复用了 ID、序号的新旧请求。回复要同时对上实际的远端地址、线上的 ID、序号和在途记录才写回；后端发出的线上 ID 由后端分配，同一个 ID 在旧请求的期限过去之前不复用给别的 flow（系统改写 ID 的平台按改写后的对应）。
- fake-ip 的 lease 在后续每个请求和写回时都检查：失效就撤销这个 flow，下一个请求重新反查。
- 连接表：`network: icmp`，目标是纯 IP，加 `echoId`；规则、链照旧。策略拒绝 `0/0`、`reason: rejected`。

**fake-ip。** 客户端 ping 假 IP `198.18.0.7`（`id=42, seq=3`）：路由前照常反查出域名、拿到 lease；选中 direct 时按 direct 节点的 `resolve` 设置解析出**同一地址族**的真实 IP 再 ping；选中 WireGuard 同样要真实的内层 IP；选中 socks 直接报不支持（不用解析）。回复交给客户端前换回 `198.18.0.7`、原 ID、原序号。没有映射的假 IP、同族解析不到、lease 失效、flow 已关，都不能把迟到的回复交给新 flow。

## 5. direct 怎么 ping

| 平台 | 做法 | 状态 |
|---|---|---|
| macOS / iOS | 非特权 `SOCK_DGRAM` + `IPPROTO_ICMP` / `IPPROTO_ICMPV6`（Apple 的 SimplePing 就是这样，也适用于 iOS）。sing-tun 记录过 macOS Network Extension 里 connected socket 写入可能 `EPIPE`，优先用不连接的收发 | 有可行的 API，**iOS NE 里待真机验收**：IPv4/IPv6、全隧道路由下请求不会绕回 `packetFlow`、Wi-Fi 换蜂窝 |
| Linux | 同上，受 `ping_group_range` 和进程组限制；raw socket 要 `CAP_NET_RAW` | 运行时检查权限，不够就记明确原因、回不可达；不替用户改 sysctl |
| Windows | IP Helper：`IcmpSendEcho2Ex`（IPv4，可指定源地址）、`Icmp6SendEcho2`（IPv6，异步） | 要从物理网卡发出（Wintun 默认路由下实测去向），等待、超时、取消期间原生缓冲由后端管 |

开了 `auto-route` 时，ping socket 也要像别的出站 socket 一样从物理网卡出去：`dial::Protect` 的语义扩展为"从选定的底层网络发出去"，Unix 在第一次发送前保护 socket，Windows 后端自己实现同样的效果。某个平台没法可靠选出口时，这个后端标成不可用（回不可达），不用本地假回答掩盖。

**direct 能承载 Echo，不代表它能转发任意 IP 包。** 节点的能力分开声明。

## 6. 首包判决：TUN 的包级 flow

Echo 没有协议栈可以交，只能在包这一层处理：第一个包路由，按 flow 转发，回包反向改写。这就是 TUN 包级 flow 的骨架，Echo 是第一个用户；以后 TUN 的 TCP、UDP 直通 WireGuard（[endpoint.md](endpoint.md) B1a，iOS 的主路径）也用它。所以 A1 按通用的首包判决来做，只是第一版只有 Echo 走它，TCP、UDP 还走现在的路径。

**同一套 Router，首包时有三种情况：**

| 首包时 | 处理 |
|---|---|
| 已经能确定动作和出口（目标是 IP、real-ip 提示已在内存、`override` 给了同族 IP） | 按原顺序匹配完。选到包级出口就装上 flow；选到只能接字节流的节点，带着这个结果交给普通路径（TCP 是系统栈 accept） |
| 只缺 DNS（fake-ip 换回域名后遇到 `ip-cidr`；或者已经选定 WireGuard、只缺真实目标 IP） | **扣住首包，异步接着判**：保留规则位置、改过的 metadata、已有的解析结果。不能跳过还没判出来的 `ip-cidr` 去用后面的规则；已经选定出口、只缺目标 IP 的，只解析目标，不重新匹配、不重新选组 |
| 确实要字节流（以后要读 TLS ClientHello 的规则） | TCP 交给系统栈，把模式快照和**续判状态**（规则位置、改过的 metadata）随转换表交给 accept，accept 读到数据后接着判、完成第一次 `pick`；系统栈回了 SYN-ACK，这条连接就固定走字节流路径 |

fake-ip 下不能"缺 DNS 就回落到 accept"：iOS 范本默认给普通域名发假 IP，回落的话主路径恰好绕开了最常见的流量。sing-box 的 `PreMatch` 本身同步，但 sing-tun 会有界地暂存首包、合并同一 flow 的后续包，在单独的任务里判，再把结果交回来；不过它在 fake-ip 缺同族地址时是拒绝，不补查（见第 1 节）。

**一致性约定：**

1. **一次判决，一个所有者。** 首包时取一次配置版本和模式，按原来的"第一条终点获胜"和 `forced_scan` 语义；`override` 按顺序生效一次；到终点才 `pick` 一次（load-balance 的 `pick` 会推进轮转，重复调用会选到别的节点）。同步预判和异步续判共用匹配代码。accept 用保存的结果，不再读模式、不再 `pick`。
2. **扣住的首包有预算。** 同一次握手重传的 SYN 合并；等判决的 TCP flow 有个数上限、暂存字节上限（含 TFO 带的数据）和固定期限，取消时释放；UDP、Echo 每个 flow 和全局都有暂存上限和期限，计入 `udp-buffer`。异步结果带 flow 代次，已经关闭、换网、lease 失效的结果不装。名额不够可以丢包，不能借机换出口。首包已经交给某条路径后，不再换到另一条。
3. **转换表不能只换 IP。** 多个来源可能用同一个源端口，两个 fake-ip / override 目标可能落到同一个真实地址：源端口、Echo ID 要保留，冲突时重新分配；正反向索引一起装好，回包换回客户端看到的两端。
4. 连接表一个 flow 一条，记原目标、fake-ip 域名、改写后的目标、规则、节点和走的是哪条路径。

**reject 也能顺势提前到 SYN**（[reject.md](reject.md) 第 4 节推后的那条）：判决已经确定是拒绝、SYN 还没交给系统栈时，`default` 直接回 RST、`drop` 直接吞掉 SYN，客户端在建连阶段就失败或超时，也不用占 TCP drop 的等待名额。需要一个有界的小表合并同一次握手的重传 SYN、避免重复记账。客户端表现会变（从"连上后被重置"变成"连不上"），单独作为一次变更，更新 reject.md 并抓包验收。它依赖的是 TCP 首包的归属、重传去重和关账做好了，不依赖 B1a，也不必排在 B1a 前面。

## 7. 分期

| 阶段 | 范围 | 验收 |
|---|---|---|
| **A1** | `match.network`；TUN 默认路由单播 Echo（v4/v6）；direct 后端（各平台分别交付）、不支持、reject/drop；首包判决、异步续判、代次、反向改写的通用骨架；连接表、上限。TCP、UDP 行为不变 | 真机分别看到"真实回复 / 明确不可达 / 纯超时"；fake-ip 同族还原、同 ID 不同来源、序号回绕、迟到的回复、换网、规则顺序、强制模式、没有权限 |
| **TUN TCP 首包拒绝**（已实现） | 确定的 reject 在 SYN 上回 RST / 吞掉 | 抓包对比 SYN 拒绝和握手后拒绝；模式、重传 SYN 的计数和名额口径 |

之后 TUN 的 TCP、UDP 走包级 flow，见 [endpoint.md](endpoint.md) B1a。
