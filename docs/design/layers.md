# 出站分层：detour、TLS、传输层和协议解耦

[trojan.md](trojan.md) 第一版把"连节点 → TLS → ws → trojan"写死在 `outbound/trojan.rs` 的 `open` 里：trojan 一定走 TLS，
socks 不能加 TLS、不能加传输层，任何节点都只能从本机直接连。这篇把这几层拆开，在配置和代码里都正交（参考 sing-box 的
`DialerOptions.detour`、`tls`、`transport`）：

- 任何流式代理协议（socks、trojan，以后的 vless、vmess、http……）都能**选择**套不套 TLS、套不套传输层；
- 有服务器的流式代理节点都能经过另一个出站（节点或分组）连到自己的服务器（`detour`，链式代理），也能不经过。

---

## 1. 配置

有服务器的流式出站（现在是 socks、trojan）在顶层多三个字段，和 `server` 同级，各协议含义相同：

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
    detour: access
    transport: { type: ws, path: /gateway }

  - tag: plain                       # 裸 trojan，直连
    type: trojan
    server: 192.0.2.20:8080
    password: secret
```

| 字段 | 规则 | 理由 |
|---|---|---|
| `tls` | **不写就是不套 TLS**，所有协议一样（trojan 也不例外）。写了就必须写 `enabled`。`enabled: false` 时不能再写别的 TLS 字段（证书、ECH、指纹、ALPN……），写了报错 | 内核不替用户决定加不加密；`enabled` 显式写出，避免"写了 server-name 以为开了" |
| `tls.*` | 其余字段和原来一样（`server-name`、`alpn`、`insecure`、`certificate`、`client-fingerprint`、`ech`），见 [trojan.md](trojan.md)、[tls.md](tls.md) | |
| `transport` | 不写就是协议直接跑在（TLS 或裸的）流上。现在只有 `ws`。明文 ws 直接做 HTTP Upgrade；有 TLS 时 ALPN 默认 `[http/1.1]`、也只能写它 | 传输层和 TLS 无关 |
| `transport.host` | 默认：`tls.server-name`（开了 TLS 才有），再默认 server 的主机名 | 和原来一样 |
| `detour` | 出站的 tag：节点或分组，可以写在后面。不写就从本机直接连服务器（不需要有叫 direct 的出站）。写 direct 节点等于直连，只是走它 | 同 sing-box |

**破坏性变化：** 原来 trojan 不写 `tls` 是默认 TLS，现在是明文。旧配置要补 `tls: { enabled: true }`。不做兼容开关：
加载时不认识的情况都报错，但"不写 tls"本身合法，所以这条变化只能靠文档和提交说明告诉用户。

WireGuard 端点这一版**不能**写 `detour`（外层 UDP 还是本机的 socket，见第 7 节）；但它可以被别人当 detour。

---

## 2. 分层

```
Node(socks/trojan/…) ─ 协议：只管自己的握手、请求头、UDP 分帧
  └ Stack（outbound/stack.rs）：可选 TLS（含 ECH 重试）→ 可选传输层（ws，含 early data）
      └ Server（outbound/server.rs）：节点地址、解析策略，经 Via 连到它
          └ Via：本机（dial::Dialer，Protect、Happy Eyeballs）或 detour 选中的路径（Picked）
```

| 位置 | 做什么 |
|---|---|
| `outbound/server.rs` | 节点的 `host:port` 和解析策略不变。`connect(via, dns)` 返回 `(Stream, 连上的地址)`：本机时 Happy Eyeballs；经 detour 时按解析出的地址**依次**试，先试先到的那种地址族，都不行再等另一种（`Late`）。下一跳报错（拒绝、连不上）才换下一个地址；经过 trojan 这类没有应答的协议时"连上"不代表通了，所以不竞速、不在发出数据后重放。所有尝试共用调用方的时限。`redial(via, addr)` 经同一条路径重连同一个地址（ECH 重试） |
| `outbound/stack.rs` | `Stack { tls: Option<NodeTls>, ws: Option<Arc<ws::Request>> }`，从配置建。`open(server, via, dns, prefix) -> (Stream, 连上的地址)`：连服务器 → TLS（开了 ECH 时和连接并行查配置，只有服务器拒绝并给了新配置时才 `redial` **同一个地址**重试一次）→ ws。early data 时把 `prefix` 交给 `EarlyStream` 后**直接返回**（首段和第一次写一起进 Upgrade，不另写）；其余情况 `prefix` 非空就写出并 flush。`prefix` 是协议给的首段（trojan 的请求头；socks 是空的，之后自己多轮协商，greeting 就是 early data） |
| `outbound/trojan.rs` | 只剩 key、请求头、流上的 UDP 帧 |
| `outbound/socks.rs` | 控制连接用 `Stack::open`；握手每轮写完、读应答前 flush（下面可能是 TLS、ws）。UDP 中继见第 4 节 |

节点的域名**由节点自己解析**（`server-resolve`，或按分流表 `purpose=node` 选出的服务器），经 detour 时交给下一跳的是 IP：
DNS 策略照常生效、ECH 能重连同一个地址、socks 中继地址是 `0.0.0.0` 时知道替换成哪个 IP。这和 sing-box 不同（它没配 resolver 时把
节点域名交给 detour，由远端解析）。需要让节点域名的查询经某个出口发出时，`server-resolve` 可以指向一台写了 detour 的 DNS 服务器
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
  到了就排到后面：DNS 的合并查询由等待者推动，没人轮询的话它占着的 `dns-inflight` 名额不还，下一跳解析自己时等不到。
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

| 节点 | 向下一跳要什么 | 说明 |
|---|---|---|
| trojan | 一条流（`Server::connect`） | `CMD=3` 和 UDP 帧都在流上。下一跳只要能 TCP |
| socks | 控制流 + 到中继的报文通道 | 控制流经 `Stack`（TLS、ws 只包它）。中继：本机时还是受保护的 UDP socket；经 detour 时是下一跳的 `connect_packet(to=中继, first=中继)`，用同一份 `udp-buffer` 预算。发：在原来的 `Held` 前面加 socks 的 UDP 头，发往中继。收：同时等控制流断开和下一跳的 `ready`（trojan 靠它把发送队列写出去）；下一跳给的 `buf[range]` 先核对来源是中继，再在这个范围上去头（偏移加回 `range.start`）。控制流断了通道就坏了 |
| direct、WireGuard | — | 自己的 `connect_packet` |

- 中继回的 `BND.ADDR` 是 `0.0.0.0` / `::` 时用这次连上的服务器 IP（`Server::connect` 返回的地址，不是 socket 的 `peer_addr`：
  经 detour 时那是第一跳）。
- 下一跳不支持报文（trojan 关了 `udp`、协议不能承载 UDP）时，这个操作就失败，带上是哪个节点；不另开本地 UDP 绕过去。
- 已知限制：控制腿和数据腿各自经 detour 拨号。下一跳 B 的域名解析出几个不同的出口时，两条腿可能从 B 的不同出口出去，
  而 socks 服务器按控制连接的来源 IP 校验 UDP 包，就会丢包。B 写成 IP（或单出口）时没有这个问题。

---

## 5. 构建、环和生命周期

顺序：`Dns::new` → 建节点和分组 → **检查拨号依赖图** → 绑定节点的 detour 和 DNS 的 detour → `Tunnel::new`。

- 节点的 detour 是 `OnceLock<WeakOutbound>`，建完所有出站后绑定（可以引用后面的分组）。`Tunnel` 强持有所有被 detour 引用的出站
  （和 DNS detour 一起去重）：只被 detour 引用的节点也要活着；弱引用避免 `Arc` 成环。
- 依赖图在原来 DNS 图（dns-detour.md 第 3 节）上加一种边：**节点 -detour-> 出站**。从所有节点、分组、写了 detour 的 DNS 服务器出发找环，
  包括没被路由引用的节点和没选中的成员。例：`exit -detour-> uplink -成员-> exit`、`DNS r -detour-> a -detour-> b -server-resolve-> DNS r`。
- detour 也能跨 DNS 制造很深的调用（每一层都在同一个任务里轮询）：沿用 DNS 深度上限 8；另加**一条路径上最多 8 个 detour**
  （`exit -detour-> … `），超过报错。
- WireGuard 端点的"入站送回自己"检查（endpoint.md）对 detour 路径同样适用：路径上不能有端点自己。

---

## 6. 测试和互通

- 单元（`stack.rs` 的 `tls_switch`、`build.rs` 的 `outbound_detour_*`、`dns/pool.rs`）：`tls` 不写 / `tls: null` / `enabled` 缺失 /
  `enabled: false` 加别的字段（含显式的默认值）；明文 ws 的 Host；socks 的动态 ECH 算进 DNS 依赖；纯出站环、经分组的环、没被引用的节点成环、
  经 DNS 的混合环、detour 深度、引用不存在、`detour` / `tls` 子字段 / ECH 子字段写成 null；只被 detour 引用的节点的持有和释放；
  路径键不拼字符串；socks 回复码哪些算"目标失败"（`reply_codes`）；socks 中继经 detour 收包（`relay_recv`：来源不对、偏移、控制流断开）。
- 集成（tests/chain.rs）：明文 trojan、明文 trojan over ws（TCP、UDP）；明文客户端连不上 TLS 服务端；socks over TLS / ws / wss；
  trojan 经 socks（TCP、trojan 的 UDP，停掉中间一跳后连不通，连接表的 `via`）；socks 经 trojan（控制腿 CONNECT、数据腿 UDP 帧发往中继）；
  socks 经 socks（UDP 两层包头）；三跳、detour 指向分组（`via = ["g/mid", "hop"]`）。
  两跳都写域名、`dns-inflight: 1`、AAAA 晚到时照样拨通（`late_aaaa_frees_dns_slot`）。
- 健康检查（tests/health.rs 的 `probe_path_keeps_switching`）：detour 是 load-balance、每次探测期间都轮转，
  重测两次后结算，回调恰好一次，别的分组照常能测。
- 和 sing-box 互通：trojan 入站分别不开 TLS / TLS / ws / wss；两跳链（trojan 经 socks、socks 经 trojan）的 TCP 和 UDP，
  停掉中间一跳确认失败（不偷偷直连）。

---

## 7. 这一版不做

- WireGuard 端点的外层 UDP 经 detour（要把 `Running` 的外层 socket 换成报文通道，监听端口、漫游另有约束）。
- 节点域名交给 detour 远端解析（第 2 节）。
- 更多传输层（grpc、httpupgrade）、mux、更多协议：分层好以后各自只加一种。
- 健康记录按路径分开：结果还是记在被测节点名下。探测结束时核对一次路径（第 3 节），挡不住记下之后 detour 再切换；
  fallback 的"连续两次成功"可能分别来自经过 B 和经过 C 的两次探测。被动复测（业务连接失败触发）也只测业务节点和
  顶层的自动分组，不按失败时实际经过的 detour 分组复测。要做的话被动请求带上失败时的路径，记录带上路径键。
- DNS 给经 detour 的 UDP 查询加 ECS 时按最长的链（9 层、每层 26 字节）留包头的地方，不按实际选中的路径算。
