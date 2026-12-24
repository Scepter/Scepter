# 出站分层：detour、TLS、传输层和协议解耦

[trojan.md](trojan.md) 第一版把"连节点 → TLS → ws → trojan"写死在 `outbound/trojan.rs` 的 `open` 里：trojan 一定走 TLS，
socks 不能加 TLS、不能加传输层，任何节点都只能从本机直接连。这篇把这几层拆开，在配置和代码里都正交：

- 任何流式代理协议（socks、trojan、vless，以后的 vmess、http……）都能**选择**套不套 TLS、套不套传输层；
- 有服务器的流式代理节点都能经过另一个出站（节点或分组）连到自己的服务器（`detour`，链式代理），也能不经过。

---

## 1. 配置

有服务器的流式出站（现在是 socks、trojan、vless）在顶层多三个字段，和 `server` 同级，各协议含义相同：

```yaml
outbounds:
  - tag: access                      # socks over WSS
    type: socks
    server: 192.0.2.10:443
    tls: { enabled: true, server-name: access.example }
    transport: { type: ws, path: /socks }

  - tag: exit                        # 明文 trojan over ws，经过 access
    type: trojan
    server: exit.example:80
    password: secret
    tls: { enabled: false }
    detour: access
    transport: { type: ws, path: /gateway }

  - tag: plain                       # 裸 trojan，直连
    type: trojan
    server: 192.0.2.20:8080
    password: secret
    tls: { enabled: false }
```

| 字段 | 规则 | 理由 |
|---|---|---|
| `tls` | socks 不写就是不套 TLS；trojan、vless 必须写。写了就必须写 `enabled`。`enabled: false` 时不能再写别的 TLS 字段（证书、ECH、指纹、ALPN……），写了报错 | 内核不替用户决定加不加密；`enabled` 显式写出，避免"写了 server-name 以为开了"。trojan 见下 |
| `tls.*` | 其余字段见 [tls.md](tls.md) 第 6 节（所有场景共用） | |
| `transport` | 不写就是协议直接跑在（TLS 或裸的）流上。`ws` 或 `grpc`（[grpc.md](grpc.md)）。明文 ws 直接做 HTTP Upgrade；有 TLS 时 ws 的 ALPN 默认 `[http/1.1]`、也只能写它，grpc 默认 `[h2]` | 传输层和 TLS 无关 |
| `transport.host` | 默认：`tls.server-name`（开了 TLS 才有），再默认 server 的主机名 | 和原来一样 |
| `detour` | 出站的 tag：节点或分组，可以写在后面。不写就从本机直接连服务器（不需要有叫 direct 的出站）。写 direct 节点等于直连，只是走它 | |

**trojan 为什么必须写 `tls`。** trojan 生来就跑在 TLS 上，几乎所有人默认它是加密的；socks 则通常是明文。
不写 `tls` 时按明文连，读配置的人会以为是加密的；按 TLS 连，又是内核替用户决定、和 socks 的规则不一致。
所以 trojan 不给默认值：加密写 `tls: { enabled: true, ... }`，明文写 `tls: { enabled: false }`，一眼就能看出来。

hysteria2 和 WireGuard 端点也能写 `detour`：它们的外层是 UDP，经 detour 时换成下一跳的报文通道（第 8 节）。

---

## 2. 分层

```
Node(socks/trojan/…) ─ 协议：只管自己的握手、请求头、UDP 分帧
  └ Stack（outbound/stack.rs）：可选 TLS（含 ECH 重试）→ 可选传输层（ws，含 early data；grpc 是共用连接上的一个流）
      └ Server（outbound/server.rs）：节点地址、解析策略，经 Via 连到它
          └ Via：本机（dial::Dialer，Protect、Happy Eyeballs）或 detour 选中的路径（Picked）
```

| 位置 | 做什么 |
|---|---|
| `outbound/server.rs` | 节点的 `host:port` 和解析策略不变。`connect(via, dns)` 返回 `(Stream, 连上的地址)`：本机时 Happy Eyeballs；经 detour 时按解析出的地址**依次**试，先试先到的那种地址族，都不行再等另一种（`Late`）。下一跳报错（拒绝、连不上）才换下一个地址；经过 trojan 这类没有应答的协议时"连上"不代表通了，所以不竞速、不在发出数据后重放。所有尝试共用调用方的时限。`redial(via, addr)` 经同一条路径重连同一个地址（ECH 重试） |
| `outbound/stack.rs` | `Stack { server, tls: Option<NodeTls>, transport }`，从配置建。`open(server, via, dns, prefix) -> (Stream, 连上的地址)`：连服务器 → TLS（开了 ECH 时和连接并行查配置，只有服务器拒绝并给了新配置时才 `redial` **同一个地址**重试一次）→ ws。early data 时把 `prefix` 交给 `EarlyStream` 后**直接返回**（首段和第一次写一起进 Upgrade，不另写）；其余情况 `prefix` 非空就写出并 flush。`prefix` 是协议给的首段（trojan 的请求头；socks 是空的，之后自己多轮协商，greeting 就是 early data） |
| `outbound/trojan.rs`、`outbound/vless.rs` | 只剩请求头（vless 还有应答头和 `flow`，[vless.md](vless.md)） |
| `outbound/framed.rs` | 流上的 UDP 通道，协议只给帧头的编解码 |
| `outbound/socks.rs` | 控制连接用 `Stack::open`；握手每轮写完、读应答前 flush（下面可能是 TLS、ws）。UDP 中继见第 4 节 |

节点的域名**由节点自己解析**（`server-resolver`，或按分流表 `purpose=node` 选出的服务器），经 detour 时交给下一跳的是 IP：
DNS 策略照常生效、ECH 能重连同一个地址、socks 中继地址是 `0.0.0.0` 时知道替换成哪个 IP。不把节点域名交给
detour 由远端解析。需要让节点域名的查询经某个出口发出时，`server-resolver` 可以指向一台写了 detour 的 DNS 服务器
（语义不同：还是本机解析，只是查询经过那个出口）。

SNI、证书校验名、ws 的 Host 仍按本节点的配置，和经不经过 detour 无关。

---

## 3. detour 的选择：每个操作选一次整条路径

- `Picked` 多一个 `via: Option<Box<Picked>>`：叶节点有 detour 时，接着对 detour 选（分组一路选到节点），再看那个节点的 detour，
  直到没有 detour 的节点。`Outbound::pick` / `peek` 一次给出整条路径。
- 一条 TCP 连接、一个新的 UDP flow、一次 DNS 交换各选一次（和分组一样）。UDP 在路由时（`Tunnel::conclude`）就选好整条路径，
  随路由结果交给映射，按路径找通道、没有就用**这同一个** `Picked` 建，中间不再选；已有的 flow 继续用原来的通道。
  期间的 ECH 重连、socks 的控制腿和数据腿、DNS 的重发和截断后改 TCP 都用这次选出的路径。切换选择只影响之后的操作。
- `via` 是 None 只表示节点没写 detour。写了但还没绑定、出站已经释放（实例正在停止）时报错，不退回直连。
- 经 detour 拨号直接调用选中节点的 `connect` / `connect_packet`，`Dial { dst: 服务器地址, inbound: None, resolved: None }`，
  不重新进路由、不占入站和连接名额、不另记一条连接。业务目标、入站、路由的解析结果只给业务节点。
- 拨号经过 detour 时装箱成 `dyn Future + Send`（同 DNS detour）：类型上是递归的。
- 经 detour 连节点的服务器（`Server::connect`）：域名解析出的地址**依次**试，不竞速（经过 trojan 这类没有应答的协议时，
  "连上"不代表通了，竞速就是在几条路上重复发同一个连接）。只有下一跳**明确报告**连这个地址失败才换下一个：
  socks 回复 3/4/5/6/8（网络、主机不可达，拒绝，超时，地址类型不支持——IPv6 不行就试 IPv4），WireGuard 隧道里连目标被拒或超时。
  下一跳自己连不上、认证失败、证书错误、中途断开不换：换地址也一样，还会把凭据多发几遍。这个"目标失败"的标记每一层返回前去掉，
  A 经 B 时 B 连不上它自己的服务器是 A 的路径问题，不让 A 换地址。另一种地址族晚到的结果（Late）在拨号期间也一直轮询，
  到了就排到后面。DNS 推动查询的任务满了时，合并查询退回由等待者推动，没人轮询的话它占着的 `dns-inflight` 名额不还，
  下一跳解析自己时等不到。
- 内核的 socks 入站连接失败时按原因回复错误码（拒绝 5、主机不可达 4、网络不可达 3、超时 6，其余 1），
  另一个 scepter 经它 detour 时据此换地址。
- 健康检查用 `peek` 选整条路径（不刷新自动分组的活跃时间、不轮转），探测走真实的 detour。结果仍记在被测节点名下，
  但探测结束时如果 detour 已经换了路径（比如 detour 是分组、期间切换了），结果是旧路径的：先不记，按新路径重测。
  最多重测两次，第三次不管路径变没变都按这次的结果记下、结束这一轮：detour 是 load-balance 时业务连接一直在轮转，
  路径可能每次都变，不封顶的话这一轮测不完，等它的手动测试回调、等它发布的父组都会卡住。
- **UDP 通道、DNS 连接池按整条路径分**：键是路径上各节点 tag 的**列表**（`[exit, access]`），不拼成字符串（tag 可以有任何字，
  `a<b` 一个节点和 `[a, b]` 两跳不能混）。同一个节点经过不同 detour 的通道不共用；经不同分组选到同一条路径的照样共用。
  UDP 还保留原来的"独占"（fake-ip 换回、override 改写的 flow 单独一个通道）。

### 3.1 连接表

`chain` 不变（路由选出的分组 + 业务节点，从外到内）。新增 `via`：detour 路径，每一跳写成 `分组/…/节点`，从近到远：
`A.detour = B`、`B.detour = 分组 g（选了 C）` 时 `chain` 以 A 结尾，`via = ["B", "g/C"]`，本机最先连的是 C。
没有 detour 时省略。App 的连接详情显示"经过"一行。

---

## 4. UDP 经 detour

每种节点向下一跳要什么集中写在 `Node::carriage`（穷尽匹配，新协议必须写）：

| 节点 | 转发 TCP 要下一跳 | 转发 UDP 要下一跳 |
|---|---|---|
| direct | — | — |
| socks | 流 | 流和报文 |
| trojan、vless | 流 | 流（关了 `udp` 时不转发 UDP） |
| hysteria2 | 报文 | 报文（关了 `udp` 也一样：QUIC 本身要报文） |
| WireGuard | 报文 | 报文 |

"下一跳能提供流"就是它能转发 TCP，"能提供报文"就是它能转发 UDP。加载时（`build/graph.rs`）按这张表沿 detour 往下推：
分组取成员的并（至少一条路径能）和交（每条都能）。一定接不上（detour 的所有路径都不行）的节点报错，例如 hysteria2
经关了 `udp` 的 trojan；只有部分路径不行、或者只是 UDP 接不上（socks 经关了 `udp` 的 trojan 还能转发 TCP）的记警告。
DNS 服务器经 detour 同样检查：`udp://` 要报文，其余要流。服务器那边支不支持（比如 hysteria2 服务器拒绝 UDP）要连上才知道，不在检查范围里。

经 detour 时各自怎么用下一跳：

- trojan：`CMD=3` 和 UDP 帧都在一条流上（`Stack::open`）。
- socks：控制流经 `Stack`（TLS、ws 只包它）。中继：本机时还是受保护的 UDP socket；经 detour 时是下一跳的
  `connect_packet(to=中继, first=中继)`，用同一份 `udp-buffer` 预算。发：在原来的 `Held` 前面加 socks 的 UDP 头，发往中继。
  收：同时等控制流断开和下一跳的 `ready`（trojan 靠它把发送队列写出去）；下一跳给的 `buf[range]` 先核对来源是中继，
  再在这个范围上去头（偏移加回 `range.start`）。控制流断了通道就坏了。
- hysteria2、WireGuard：外层的 UDP 包经下一跳的报文通道发出，见第 8 节。
- 中继回的 `BND.ADDR` 是 `0.0.0.0` / `::` 时用这次连上的服务器 IP（`Server::connect` 返回的地址，不是 socket 的 `peer_addr`：
  经 detour 时那是第一跳）。
- 下一跳不支持报文（trojan 关了 `udp`、协议不能承载 UDP）时，这个操作就失败，带上是哪个节点；不另开本地 UDP 绕过去。
- 已知限制：控制腿和数据腿各自经 detour 拨号。下一跳 B 的域名解析出几个不同的出口时，两条腿可能从 B 的不同出口出去，
  而 socks 服务器按控制连接的来源 IP 校验 UDP 包，就会丢包。B 写成 IP（或单出口）时没有这个问题。

---

## 5. 构建、环和生命周期

顺序：`Dns::new` → 建节点和分组 → **检查拨号依赖图**（`build/graph.rs`）→ 绑定节点的 detour 和 DNS 的 detour →
**检查 detour 链能不能接上**（第 4 节）→ `Tunnel::new`。

- 节点的 detour 是 `OnceLock<WeakOutbound>`，建完所有出站后绑定（可以引用后面的分组）。`Tunnel` 强持有所有被 detour 引用的出站
  （和 DNS detour 一起去重）：只被 detour 引用的节点也要活着；弱引用避免 `Arc` 成环。
- 依赖图在原来 DNS 图（dns-detour.md 第 3 节）上加一种边：**节点 -detour-> 出站**。从所有节点、分组、写了 detour 的 DNS 服务器出发找环，
  包括没被路由引用的节点和没选中的成员。例：`exit -detour-> uplink -成员-> exit`、`DNS r -detour-> a -detour-> b -server-resolver-> DNS r`。
- detour 也能跨 DNS 制造很深的调用（每一层都在同一个任务里轮询）：沿用 DNS 深度上限 8；另加**一条路径上最多 8 个 detour**
  （`exit -detour-> … `），超过报错。
- WireGuard 端点的"入站送回自己"检查（endpoint.md）对 detour 路径同样适用：路径上不能有端点自己。

---

## 6. 测试和互通

- 单元（`stack.rs` 的 `tls_switch`、`build/tests.rs` 的 `outbound_detour_*`、`build/graph.rs`、`dns/pool.rs`）：`tls` 不写 / `tls` 不是映射 / `enabled` 缺失 /
  `enabled: false` 加别的字段（含显式的默认值）；明文 ws 的 Host；socks 的动态 ECH 算进 DNS 依赖；纯出站环、经分组的环、没被引用的节点成环、
  经 DNS 的混合环、detour 深度、引用不存在、detour 链上下层接不上（null 由整份配置的预检拒绝，见 `config` 的 `strict` 测试）；只被 detour 引用的节点的持有和释放；
  路径键不拼字符串；socks 回复码哪些算"目标失败"（`reply_codes`）；socks 中继经 detour 收包（`relay_recv`：来源不对、偏移、控制流断开）。
- 集成（tests/chain.rs）：明文 trojan、明文 trojan over ws（TCP、UDP）；明文客户端连不上 TLS 服务端；socks over TLS / ws / wss；
  trojan 经 socks（TCP、trojan 的 UDP，停掉中间一跳后连不通，连接表的 `via`）；socks 经 trojan（控制腿 CONNECT、数据腿 UDP 帧发往中继）；
  socks 经 socks（UDP 两层包头）；三跳、detour 指向分组（`via = ["g/mid", "hop"]`）。
  两跳都写域名、`dns-inflight: 1`、AAAA 晚到时照样拨通（`late_aaaa_frees_dns_slot`）。
- 健康检查（tests/health.rs 的 `probe_path_keeps_switching`）：detour 是 load-balance、每次探测期间都轮转，
  重测两次后结算，回调恰好一次，别的分组照常能测。
- 和一个独立实现的代理互通：trojan 入站分别不开 TLS / TLS / ws / wss；两跳链（trojan 经 socks、socks 经 trojan）的 TCP 和 UDP，
  停掉中间一跳确认失败（不偷偷直连）。

---

## 7. 这一版不做

- 节点域名交给 detour 远端解析（第 2 节）。
- 更多传输层（httpupgrade）、mux、更多协议：分层好以后各自只加一种。
- 健康记录按路径分开：结果还是记在被测节点名下。探测结束时核对一次路径（第 3 节），挡不住记下之后 detour 再切换；
  fallback 的"连续两次成功"可能分别来自经过 B 和经过 C 的两次探测。被动复测（业务连接失败触发）也只测业务节点和
  顶层的自动分组，不按失败时实际经过的 detour 分组复测。要做的话被动请求带上失败时的路径，记录带上路径键。
- DNS 给经 detour 的 UDP 查询加 ECS 时按放得最少的协议（vless，8192 字节）和最长的链（9 层、每层 28 字节）算上限，不按实际选中的路径算。

---

## 8. 外层是 UDP 的节点经 detour（hysteria2、WireGuard）

hysteria2 的 QUIC 包、WireGuard 的密文本来从本机受保护的 UDP socket 发出。写了 `detour` 时换成**下一跳的报文通道**
（`connect_packet`）：下一跳能转发 UDP 就行（socks 的中继、trojan 的 UDP 帧、另一个 hysteria2 的 datagram、WireGuard 隧道）。
下一跳不支持 UDP 时建连失败，不另开本地 socket 绕过去。

```yaml
outbounds:
  - { tag: hy, type: hysteria2, server: hy.example:443, password: x, detour: uplink }
endpoints:
  - { tag: wg, type: wireguard, ..., detour: uplink }   # 不能再写 listen-port
```

### 8.1 共用的外层（`dial::outer`）

把一个 [`Packet`] 包成"给 IP:端口发字节 / 收（字节, 来源）"：

- **发：** 每个包按 `limits.udp-buffer` 复制一份（前面留出下一跳包头的空位），交给下一跳。预算不够、下一跳的队列满时这个包丢掉。
  QUIC 的驱动不等它：报文通道没有"可写"的通知，交给下一跳就算发出去了。流上的数据 QUIC 会重传，
  承载 UDP 的 datagram 丢了就是丢了（和 UDP 一样）。
- **收：** QUIC 的驱动在自己的 `poll` 里同步地收，不能 `await`（WireGuard 用 `recv` 等）。等待时把下一跳的接收端**移进**一个 future
  （`ready()` 借用它），就绪后连同结果交还；等待的登记一直在同一个 future 里，不会因为每次 poll 重建而丢掉唤醒。
  不改 `PacketRecv`，不另起泵任务、不多一次复制。来源是域名的包丢掉，IPv4 映射的 IPv6 换回 IPv4。
- **通道断了**一律报 `BrokenPipe`（下一跳报的种类可能恰好是会被当成单个包出错的 `ConnectionReset`），之后一直报它。
- **预算在构造时注入。** 纯 TCP 的 hysteria2 业务、TUN 直通到 WireGuard 的首包都没有调用方给的预算，所以 `Shared`（里面有 `udp-buffer` 预算）
  （字节预算 + 拒绝计数）在建出站之前建好，出站、DNS、Tunnel 共用同一份；拒绝回调只拿着计数器，不拿着 Tunnel。
- 选到的末端是 direct（没有更深的 detour）时和不写一样用本机 socket（`server::outer_path`，同 `Server::connect`）。
- 节点自己的域名仍由节点自己解析，交给下一跳的是 IP（第 2 节）。

### 8.2 hysteria2：连接按路径分

- 每条连接记着自己的路径（`Picked::path`，本机直接发是空的）。每个操作按它这次选出的路径找连接：最近用的那条路径一样就用它，
  否则在还活着的连接（登记里的弱引用）里找同一条路径、还能开流的；都没有才在这条路径上建一条。找到或建好的成为"最近用的"。
- 节点只强持有最近用的一条：别的路径上的连接只被它上面的流、会话拿着，都结束了就关，不会为每条用过的路径一直保活。
  detour 是 selector 时切换只影响之后的操作；在两条路径之间来回切换时，旧路径上还有流的话接着用它。
  detour 是 load-balance 时两条路径都空闲后交替使用会重新握手、认证（代价是握手，不是错误）。
- 建连按路径各有一把锁：同一条路径上同时来的请求只建一条，一条路径卡在握手时不挡着别的路径。
- QUIC 连接下面是"本机 socket 或报文通道"，由连接的驱动任务独占（transport/quic/socket.rs）。经 detour 时不设不分片、
  不探测路径 MTU，一直用 1200 字节的包（中间还有别的协议的包头；混淆时每个包再加 8 字节的盐，发出 1208 字节）。
  来源不是这个通道发往的服务器地址的包丢掉。**现在的**通道断了（`BrokenPipe`）是外层坏了：驱动马上结束，
  连接立刻报错（每条连接一个驱动，不影响别的连接），看守任务把它从节点上摘掉。本机 socket 收到的单个 ICMP 报错
  （端口、主机、网络不可达）只当丢了一个包，socket 本身失效才算外层坏了。
  跳端口前的旧通道（或旧 socket）坏了只是不再收它；新旧两个都有包时轮流收，旧的不会被新的饿死。
- **端口跳跃**经建连时选出的同一条路径（`Picked` 的克隆）开新通道，在驱动里作为一个子状态推进（不在驱动里等它），
  10 秒时限，连接关了就放弃；开不了就接着用现在的。组好还没发出去的包之后从新的外层发，不会发两次。
  跳跃要的 DNS 是弱引用（DNS 不归节点管）。

### 8.3 WireGuard：路径按运行定

WireGuard 的一次运行（外层、所有对端的会话）被很多入口共用：业务的 TCP/UDP/ping、TUN 直通、对端主动的流、用户态栈。
后几种不经过 `pick`。所以 detour 路径**一次运行选一次**：

- `Node::detour_path` 对端点转给 `WireGuard::detour_path`：这次运行已经定下路径就返回它；还没定时现在选并定下（`peek` 只读地选、不定下，
  健康检查不替业务做决定，真的启动时再选）。定下在同一把锁里，同时来的几个 `pick` 看到同一条路径。
  所以连接表的 `via`、回环检查（第 5 节，端点送回自己）、UDP 通道的路径键看到的都是实际的路径。
- 定下了却一直没启动（那次操作被回环检查拒绝、被取消）的路径 15 秒后作废，重新选：不会一直钉在一条路径上，手动切换 detour 分组照样生效。
  启动失败时只清掉自己用的那份（按编号核对，不清换网后别人新定的）。启动有 10 秒时限，卡住的下一跳不会一直占着启动锁。
- 业务操作（用户态栈的 TCP、UDP 通道、TUN 直通的判决）准备好运行后**核对**运行实际的路径就是自己选出的 `via`：
  选路之后运行可能作废、按新选的路径重启了，这时放弃这次操作，不走一条没经过回环检查的路径。对端主动的流（`accept`）不经过 `pick`，不核对。
- 运行结束（换网、停止、外层断了）时在同一个临界区里增代、清 UDP 表、摘下运行、**清掉定下的路径**，下一次用时重新选。
  启动失败也清掉（比如 detour 的成员连不上，分组下一次可以选别的）。detour 是分组时，切换只影响下一次运行，不打断这次运行上所有的流。
- 外层是一个通道，发往所有对端（`connect_packet(to = None, first = 第一个对端)`，每个包带地址）。认证通过的包照常按来源更新对端地址（漫游），
  来源是下一跳报告的。
- **外层断了**：收包任务把整次运行作废（和换网同样的清理），已有的 UDP 通道收到错误、映射结束，不会一直等。
  原来本机 socket 收包出错也改成这样（之前只标记坏了，等下一次 `prepare` 才清理）。外层在运行发布之前就断了（收包任务的作废找不到它）时，
  发布前看到它已经坏了就不发布；`prepare` 遇到坏了的运行也做完整的作废，不只是停掉任务。
- 通道一直有包时收包不会让出，收包任务每 32 个包让出一次。
- `listen-port` 和 `detour` 不能同时写：经 detour 时本机没有让对端连过来的端口。每个对端都要写 `server`（原来的规则：
  没有 `listen-port` 时对端必须写 `server`）。`accept` 照常有效：会话建立后对端主动发起的流照样能进来。

### 8.4 限制

- 经 detour 时不探测路径 MTU。WireGuard 经 WireGuard：两层 `mtu` 都是 1420 时，满长的内层包在下层是 1420 + 32 + 28 = 1480 字节，
  放不进下层 1420 的内层包，会被丢掉；小包（握手）能通不代表大包能通。要把上层的 `mtu` 调小（例如 1340）。
- hysteria2 的 Brutal、端口跳跃、混淆照常生效；pacing 在报文通道上方，下一跳自己的拥塞控制再管一层。
- 外层的包和业务的 UDP 共用 `udp-buffer`：业务一个很大的 UDP 首包（等通道建好才发）可能占掉大部分预算，`udp-buffer` 很小时
  QUIC 的握手包会因为预算不够发不出去，只能等建通道超时。默认的预算远大于一个包，没有为握手单独预留。
- 健康检查冷启动 WireGuard 时，启动真的选一次 detour（会推进 load-balance、定下路径给之后的业务用）；hysteria2 由探测建起来的连接，
  之后跳端口时下一跳解析自己用的不是只读的方式。
- 宿主直接 drop 实例（没有 stop）时，同步关闭只覆盖 hysteria2，不覆盖 WireGuard 端点（原来就是这样）：经 detour 的 WireGuard 外层
  要等实例里的 Tunnel 释放才关。

### 8.5 测试

- 单元：WireGuard 经 socks 收发内层 UDP、路径按运行定下（`peek` 不定下）、socks 停了通道报错、运行作废、表清空、不退回本机（`outer_via_socks`）；
  `detour` 和 `listen-port` 互斥；hysteria2 的 detour 参与判环。
- 集成（tests/hysteria2.rs）：经 socks 的 TCP、UDP（4000 字节，含 hysteria2 的分片），连接表的 `via`，停掉 socks 后连不上、没有直连服务端（`via_socks`）；
  经 socks 跳端口，只认证一次（`port_hopping_via_socks`）；hysteria2 经 hysteria2（`via_hysteria2`）。
