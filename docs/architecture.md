# 内核代码结构

[design/](design/) 讲的是"配置长什么样、行为是什么"，这篇讲"代码里怎么分工"；每个字节花多少、往哪个方向改，见 [design/dataplane.md](design/dataplane.md)。

第 1～5 节是现在的样子和要守住的约定；第 6 节是还没有对应功能、但方向已经定下的设计，等功能落地时照着做。

---

## 1. 一条连接怎么走

```
入站 socks          Tunnel                 Router            出站 / DNS
   │  握手，读出目标      │                       │                   │
   │── connect(meta) ──▶│── route(meta) ──────▶│                   │
   │                    │                       │─ 需要 IP 时 ─────▶ Dns::resolve（purpose=route）
   │                    │◀── Action ────────────│                   │
   │                    │   Forward(出站) ── 分组先 pick 到节点 ───▶ Node::connect ─▶ dial
   │                    │   HijackDns → 由 DNS 模块回答
   │◀── Peer ───────────│
   │  回复客户端成功       │
   │── serve(peer) ────▶│  转发，或者在这条连接上回答 DNS 查询（Dns::exchange，purpose=client）
```

分成 `connect` 和 `serve` 两步，是因为 socks5 要等连上目标之后才能回复成功。

UDP 没有连接，分两层：

- **flow** =（来源, 目标），是路由的单位：第一个包决定走哪个出站，flow 有效期内不变（空闲 `limits.udp-timeout`，默认 5 分钟后重新路由）。
- **映射**（Mapping）= 一个来源的所有 flow。同一个来源走同一个出站的 flow 共用一个报文通道，所以：
  - 不管发往哪个目标，对方看到的都是同一个地址（映射行为：endpoint-independent mapping，EIM）；
  - 没联系过的地址发到这个地址的包，也照样交给客户端（过滤行为：endpoint-independent filtering，EIF）。

  EIM + EIF 合起来就是俗称的 full-cone。范围是同一个会话、同一个来源、同一个出站、同一种 IP 协议：走不同出站的 flow 对外地址不同；direct 的 IPv4、IPv6 共用一个端口，但 IP 自然不同；本机有多个出口时，系统也可能按目标选不同的本地 IP。出口后面还有 NAT（家里的路由器、远端代理）时，最终表现还要看它们，scepter 改变不了。

```
入站（socks5 UDP ASSOCIATE）        UdpSession（tunnel/udp/）                出站 / DNS
   │  校验来源、去掉包头                 │                                        │
   │── submit(来源, 目标, 数据) ───────▶│ 按来源找映射（没有就建一个任务）          │
   │                                    │  映射里按目标找 flow，新 flow 路由一次    │
   │                                    │   Forward → 选到的节点的通道（没有就建）─▶ Node::connect_packet
   │                                    │   HijackDns → 每个包交给 Dns::exchange    │
   │◀── recv() → (客户端, 发送方, 数据) ─│  回包                                    │
   │  加上包头，发回客户端                 │                                        │
```

| 问题 | 现在的做法 |
|---|---|
| 出站接口 | `Node::connect_packet` 返回 `Packet`：发送端 `PacketSend::send_to` 和接收端 `PacketRecv`（`ready` 等到可能有包，`try_recv` 不等待地收一个），包连同它占着的缓冲预算（`budget::Held`）按值交给 `send_to`，排队的通道（trojan）带着它排队、写完才还；保留报文边界，每个包都带对方地址（`Address`，经过代理时可能是域名）。不装成 `Stream`。两端分别归映射和它的收包任务所有，各自独占（`&mut self`），所以 socks 的控制连接归接收端，不用加锁。`Node::packet_targets` 给出 flow 可以发往的地址（direct 在这里解析域名） |
| 通道 | 按（来源, 出站）共用：一个映射里每个出站最多一个通道。通道收到的包不管来自哪里都交回这个来源（不过滤，EIF；direct 的独占通道例外，见"回包地址"）。通道坏了只由接收端报告（`ready` / `try_recv` 返回错误）；`send_to` 返回错误只丢这一个包 |
| flow 内 | 路由和建通道期间到达的包先攒着（8 个，满了丢） |
| 不等待 | 映射的任务不等网络、不等回包队列：回包、DNS 应答排不进去就丢；`send_to` 的约定是不等网络（见 `dial::PacketSend`），direct、socks 出站和 socks 入站发包都直接调用非阻塞的 `send` / `sendto`（`dial::udp_send_now`），socket 发送缓冲满了就丢；trojan 放进通道自己的队列（满了丢），由收包任务写进流；内核自己的 DNS 查询也把发送算在每次尝试的 2 秒时限里。所以计时器、通道关闭和控制连接总能及时处理。出站经 `dial` 建的 UDP socket 和 socks、direct 入站的 UDP socket 建好时都把发送缓冲调到放得下最大的包（`dial::configure_udp`：Apple 上默认只有 9216 字节，更大的包 `sendto` 直接失败），桌面上接收缓冲调到 1 MiB（Linux 上内核不报错，只把它截到 `net.core.rmem_max`，默认配置下能放的数据约 208 KiB，只有五分之一；要更大得调大这个 sysctl）；只调大不调小 |
| 一个 socks5 关联 | 一个来源可以有很多目标，每个目标单独路由（比如同一个 socket 发普通数据和发往 53 端口的 DNS 查询，可以分别转发和劫持）。不按第一个包给整个关联或整个来源定一次路由：那样同一来源后面发往别处的包（比如 DNS 查询）只能跟着第一个包走 |
| 生命周期 | 映射 `limits.udp-timeout`（默认 5 分钟，不能少于 RFC 4787 要求的 2 分钟）没有客户端发出的包就结束（回包不续命：full-cone 下谁都能往映射的端口发包，否则外面一直发包就能让映射一直占着名额。RFC 4787 只要求发出的包续命）。只收不发的应用会因此断开。没有通道的映射（通常只有劫持的 DNS，正在路由、建通道、回答查询的除外）在外面不占端口，10 秒就结束：比如 socks5、direct 入站上每个查询换一个源端口的客户端，等 5 分钟名额很快就满了（按"有没有通道"判断，不用认协议）。TUN 的 `system-dns` 查询根本不建映射，见下面"上限"一格。flow 空闲 `udp-timeout` 后，下一个包重新路由；flow 满了时先清掉空闲的。通道出错时删掉它和用它的 flow，下一个包重建。共用的通道和映射一样只靠发出的包续命：没有 flow 用它、`udp-timeout` 内也没经它发出过包就关掉，名额还回去（换了节点后旧节点的通道，比如手动切换、自动选择换了节点、负载均衡给新 flow 选了别的成员）；映射一直有客户端的包时，每 30 秒清一次空闲的 flow 和这样的通道。映射的子任务（路由、建通道、收包，里面是出站的实现）panic 时只结束这个映射，记一条错误日志，flow 记下原因；不往上传给会话和入站（TUN 的同一个任务还管着 TCP）。socks5 关联在 TCP 控制连接断开，或者客户端 `udp-timeout` 没发 UDP 包（包括一直不发第一个包）时结束。之后只有客户端发的包续命 |
| 时限 | 一个 flow 的路由（含 direct 解析目标）10 秒；建通道另算 10 秒：通道属于整个映射、被很多 flow 共用，不算在某个 flow 头上。所以第一个包最多可能等 20 秒 |
| 上限 | 整个内核最多 `limits.udp-mappings` 个映射（默认 1024，所有入站共用），满了丢掉新来源的包，不挤掉旧映射（P2P、游戏要保住对外地址）；排队中的包（还没发出、还没交给入站、劫持的 DNS 查询和应答）全内核共用 `limits.udp-buffer` 预算（默认 8 MiB），超出就丢；QUIC 嗅探重组 ClientHello 时收下的数据也从这份预算里扣（[design/sniff.md](design/sniff.md) 第 5 节）。`limits.udp-flows` 限所有映射的 flow 总数（默认不限），满了只清自己超时的 flow，不挤掉还在用的；每个映射最多 1024 个 flow、同时路由 16 个新 flow、同时回答 4 个劫持的 DNS 查询。TUN 的 `system-dns` 查询不建映射（`UdpSession::submit_dns`），每个会话同时最多回答 `dns-inflight` 两倍个 |
| 回包地址 | 原样交给客户端：direct 是对方的实际 IP:端口（目标是域名也一样，不写回域名：不少客户端不认域名类型的 UDP 回包；共用通道时回包也分不清属于哪个域名）。socks：上游包头里的地址，可能是域名。劫持：原来的目标。`override` 改写过目标的 flow 独占一个通道，上面的回包发送方都换成原来的目标（TUN 下系统只认原来的目标）：共用通道上分不清回包属于哪个 flow，目标是域名、经过代理时回包的 IP 也对不上。所以这种 flow 对外不和别的 flow 共用地址，flow 删掉时通道一起关。direct 的独占通道只收它发往过的地址发来的包（IP 和端口都要对上；flow 换了另一种协议的地址时加上那个）：否则谁往这个端口发包，都会被当成原来的目标发来的交给客户端。来源在收包时比，不靠 connect。独占通道每种 IP 协议一个 socket（flow 换到另一种协议的地址时再建），尽量 connect 到那种协议现在的目标，只是为了快：Apple 上 connect 过的 socket 发一个包的指令数约是 `sendto` 的三分之一，经 direct 入站转发、回显一个包，进程的指令数少约四分之一。connect 的副作用都有退路：之前的包引起的 ICMP 错误（主机不可达、包太大）报在下一次收发上，发包时碰到就再发一次（那次的包没发出去），收包时当成丢了一个包；源地址在 connect 时定死，同一块网卡换了地址后发包报地址不可用、网络不可达，就重新 connect；connect 不上就用 `sendto`。不用双栈 socket：Apple 上双栈 socket connect 过一种协议的地址后，就再也收不到另一种协议的包，断开了也一样 |
| direct 选 IP | 按解析结果的顺序（IPv4 在前）用第一个；UDP 没法试连，发出去也不知道对方收没收到。只有本机明确发不出去（网络不可达、协议不支持，比如只有 IPv6 网络）时，flow 换成另一种协议的下一个 IP；只轮换不删，网络恢复后还能换回来。共用的通道是一个双栈 socket，IPv4、IPv6 共用一个端口，本机不支持 IPv6 时退回只有 IPv4 的 socket；独占的通道每种协议一个 socket（见"回包地址"）。和 TCP 一样不发往这个实例自己入站监听的地址（direct 入站的目标就是它自己，见 [design/mode.md](design/mode.md) 第 7 节），flow 建不起来 |
| TUN | TUN 收到的是原始 IP 包，先变成 TCP 连接和 UDP 包，再交给 Tunnel / `UdpSession`。原始包不进入 Tunnel。TCP 交给系统协议栈：包改写后转给网卡地址上的监听。UDP 直接解析，整个网卡一个 `UdpSession`（EIM），回包以实际发送方为源地址构造后写回（EIF）；发送方是域名、或和客户端不是同一种 IP 时丢掉 |

---

## 2. 目录

```text
src/
├── lib.rs            对外的类型；内核边界写在模块注释里
├── main.rs           命令行外壳
├── layers.rs         依赖方向的测试（第 3 节）
│
│   ── 生命周期和控制 ──
├── instance.rs       启动、等待、停止
├── prepare.rs        启动前的准备和更新：要把内核整个建一遍才能检查的（远程规则集换上候选版本）
├── control.rs        运行中的控制接口：分组、出站模式、连接、流量、网络环境（默认网卡、Wi-Fi 名字）
├── api/              Control API：HTTP + SSE，只通过 Control 和日志缓冲读写内核
├── logs.rs           最近日志的缓冲和 tracing Layer，宿主自己决定装不装
│
│   ── 组装 ──
├── build/            配置 → 运行时对象，检查也都在这里；换配置时从头再跑一遍
│   ├── mod.rs        解析引用、按依赖顺序建，得到 Tunnel
│   ├── plan.rs       分组的规划：成员、启动时的选择，启动和离线预览共用
│   ├── preview.rs    隧道没运行时的预览、预选
│   ├── graph.rs      拨号依赖图：成环、深度，detour 链上下层能不能接上
│   ├── rules.rs      路由规则
│   └── tun.rs        TUN、tproxy 入站的检查，和 fake-ip 地址池的关系
├── config/           YAML → 结构体，每一节一个文件（inbound、outbound、endpoint、group、transport、dns、route、limits），
│                     不做业务逻辑；de 是共用的读法，strict 是整份文本的检查，secret 是脱敏
│
│   ── 数据面 ──
├── tunnel/
│   ├── mod.rs        Tunnel：一份配置建出来的对象图（路由、DNS、出站、分组）
│   ├── shared.rs     Shared：整次运行只有一份的状态（名额、连接表、网络代数、任务登记、计数）
│   ├── network.rs    网络环境变了：默认网卡、Wi-Fi 名字的唯一入口，换网时 reset
│   ├── dispatch.rs   路由并选到节点：反查、走规则、嗅探后续判、`pick`，TCP、UDP、ping 共用
│   ├── tcp.rs        TCP 连接的执行：connect、serve、嗅探首包、劫持 DNS、拒绝
│   ├── udp/          UdpSession（按来源分给映射）和 mapping（按 flow 路由、按节点共用通道）
│   ├── echo.rs       ping（ICMP Echo）会话（docs/design/icmp.md）
│   ├── relay.rs      双向转发、半关闭
│   ├── connections.rs、history.rs、rejects.rs   连接表，按秒的流量，名额用完的计数和限频告警
├── inbound/          入站：监听、握手、交给 Tunnel（socks；direct 不握手，当 DNS 服务器用）
│   ├── tun/          把 IP 包变成连接和包；TCP 在 SYN 上判决（judge）、直通 WireGuard（through）、分片重组（frag）
│   ├── tproxy/       Linux 透明代理（design/tproxy.md）
│   └── endpoint.rs   WireGuard 对端主动访问（design/endpoint.md 第 6 节）
├── route.rs          匹配规则 → Action（只判断，不执行）
├── outbound/         出站：节点（direct、socks、trojan、vless、hysteria2）、分组（group）、连到代理节点（server）、
│   │                 节点的流（stack：服务器 → TLS → 传输层）、流上的 UDP（framed）、direct 的 ping（ping）
│   └── wireguard/    端点：mod（选对端、分端口、准备）、running（一次运行的收发）、dispatch（内层包交给谁）、
│                     udp（报文通道）、stack（用户态 TCP）
├── health/           分组的健康检查：健康表、HTTP / HTTPS 测试（probe）、调度器（scheduler）
├── dns/              server（一台服务器）、rule（分流表）、upstream（缓存、合并、名额、收发）、resolved（两族怎么等）、
│                     message（报文）、udp / stream / https（怎么发）、pool（连接池）、flight（并发合并）、ech、
│                     fakeip（地址池）、reverse（real-ip 反查表）
│
│   ── 资源 ──
├── storage/          文件来源、一次取定的输入、保存的选择和模式、原子写和跨进程锁（docs/design/storage.md）
├── resource/         外部资源：本地文件、远程名单的下载（fetch、http）、缓存（cache）、运行中的刷新（remote）
├── ruleset.rs        规则集：具名的域名、网段名单，解析、索引（docs/design/rule-set.md）
│
│   ── 协议和系统 ──
├── protocol/         协议编解码，入站和出站共用（socks5、trojan、vless、hysteria2、h3）
├── transport/        叠在任意流上的传输层：TLS（BoringSSL）、WebSocket、gRPC；quic/ 是 hysteria2 用的 QUIC 部件
├── dial/             所有向外的 socket 都从这里建：Dialer、Happy Eyeballs（race）、报文通道 Packet（packet）
├── platform/         跟操作系统打交道：TunDevice、打开网卡、自动路由和系统 DNS、防回环（Network）、换网监控
│
│   ── 值和算法 ──
├── session.rs        Address、Metadata（只放数据）、Dial（出站拨号要的信息）
├── domain.rs、rule.rs、ssid.rs、sniff/   域名匹配；路由和 DNS 共有的条件；Wi-Fi 名字；从首包取域名
├── packet.rs         IP 包的解析和构造，TUN 和 WireGuard 共用
├── budget.rs         `limits.udp-buffer` 的字节预算，占着预算排队的包 Held
└── mode.rs、clock.rs、stats.rs、udp_stats.rs
```

功能来了再加文件，不提前建空目录。以后大概会有：`dns/` 下的 hosts、`provider/`；`platform/` 里还会加 Android 的 protect（见 [platform.md](design/platform.md)）。

测试超过两百行左右就放到旁边的 `tests.rs`（`foo.rs` 的在 `foo/tests.rs`），照样是子模块，能看到私有的东西。

---

## 3. 寿命和依赖方向

### 3.1 状态按寿命放

| 寿命 | 放在哪 | 有什么 |
|---|---|---|
| 一次运行 | `tunnel::Shared` | 名额（TCP、UDP 映射、flow、通道、`udp-buffer`）、连接表和流量、网络代数、任务登记、拒绝计数 |
| 一份配置 | `Tunnel` | 路由、DNS、出站、分组、健康检查、端点 |
| 一次网络 | 各自的"代次" | DNS 的连接池和在途查询、QUIC 连接、WireGuard 的一次运行（`Running`）、UDP 映射 |
| 一条连接、一个 flow | `Registration`、`Picked`、`Paused` | 登记时的网络代数，选定的整条拨号路径，停在嗅探规则的路由 |

现在一次运行只有一份配置，两者一起生灭；分开是为了热更新（6.4）。新加的状态先问一句：**换一份配置时它该不该留下**，
该留的放 `Shared`，而且 `Shared` 不能拿着任何按配置建的对象。

有运行状态的出站（自己的 socket、连接、后台任务）实现 `outbound::Runtime`，由 `Node::runtime` 交出来，
换网、停止、直接 drop 都由 `Tunnel` 统一处理，不各自接线。

强引用不能成环：出站之间、DNS 指向出站用弱引用，长期留着的记录（比如被动检查的冷却时间）只记 tag、不拿着节点。
成环的话停止后一整份配置都释放不掉，测试用 `Weak` 检查（`build/tests.rs` 的 `*_released`、`health` 的 `passive_records_do_not_hold_nodes`）。

### 3.2 谁能用谁

```text
api ─▶ control ◀─ instance ─▶ prepare ─▶ build
          │          │                     │ 组装
          │          ▼                     ▼
          │       inbound ─────────────▶ tunnel ─▶ route、health
          └────────────────────────────────▲
                                           │
                                           ▼
                                 dns ◀──▶ outbound ─▶ transport、protocol ─▶ dial ─▶ budget、session
```

- 下层不能用上层：`config` 只描述、不组装；`storage`、`resource` 不知道内核怎么建；`outbound`、`dns`、`route` 不知道谁在用它们。
  `layers.rs` 的测试守着这几条，加了反向依赖、加了新模块却没归类都会失败（按文字查 `crate::…`，不是完整的解析）。
- 要分清三种环。**模块**互相引用不是问题（`dns` 和 `outbound`、`health` 和 `outbound` 本来就互相要，都在同一层）；
  **拨号**成环会死等，`build/graph.rs` 在加载时检查；**强引用**成环会泄漏，见 3.1。
- 都在一个 crate 里：体积、泛型的优化不受影响，边界用 `pub(crate)`、`pub(super)` 和上面的测试守。
  真有独立的使用者或者可选的大依赖（MITM 的脚本引擎）时再拆 crate。

### 3.3 加东西时改哪里

出站、入站、传输层的种类都是枚举，决定行为的 `match` 不写通配：加一种以后编译器会逐个指出要补的地方。

| 加什么 | 改哪里 |
|---|---|
| 出站协议 | `config/outbound.rs` 加结构和 `NodeConfig` 分支；`protocol/` 写编解码；`outbound/<协议>.rs` 写握手；`outbound/mod.rs` 的 `Kind` 和各分支。流式代理的服务器、TLS、传输层用 `Stack`，UDP 帧用 `framed.rs` |
| 入站 | `config/inbound.rs`（包括 `listen`、`protects_sockets`）；`inbound/<协议>.rs`；`inbound/mod.rs` 的 `bind_listener` |
| 传输层 | `config/transport.rs`；`transport/<名字>.rs`；`outbound/stack.rs`；`transport/tls_config.rs`（ALPN、能不能叠 TLS） |
| 有后台连接的出站 | 实现 `Runtime`，在 `Node::runtime` 里交出来 |

---

## 4. 核心抽象

| 抽象 | 职责 | 不做什么 |
|---|---|---|
| `Instance` | 持有入站任务；启动时一次性检查配置和端口；`stop` 取消入站后等所有登记过的任务（连接、UDP 映射和它的子任务）结束；连接尝试不另开任务。内核自己的 DNS 查询（合并查询）由 DNS 的任务推动，等待的人走了也查完、写进缓存：任务最多 `dns-inflight` 的 4 倍个（满了退回由等待者推动），各有 5 秒总时限，有查询排队等名额时没人等的马上放弃，关 DNS 时取消（`dns/flight.rs`） | 不初始化日志、不读文件、不建运行时 |
| `build` | 把 tag 引用变成对象（路由规则直接拿着 `Outbound`），检查引用是否存在；分组按依赖顺序建，检查成环 | 运行时不再按字符串查找 |
| `Metadata` | 一条连接的数据：入站、来源、目标、路由时的解析结果、real-ip 反查出的域名提示（只给域名规则用） | 不调 DNS、不做判断 |
| `Router` | 按顺序匹配，返回 `Action`（`Forward(出站)`、`HijackDns` 或 `Reject`，[design/reject.md](design/reject.md)）和决定它的规则的名字（连接表、日志用）；途中执行修改类规则（`override`）；需要 IP 时惰性解析；出站模式是全局、直连时把"交给出站"和"拒绝"换成模式的出站（[design/mode.md](design/mode.md)） | 不连接、不转发 |
| `Tunnel` | 执行 Action：是分组就先选到节点（每条连接、每个 UDP flow 只选一次）；限时；转发；连接表（[connections.md](design/connections.md)） | 不解析协议 |
| `UdpSession` | 一个入站会话的映射表：每个来源一个映射任务，任务里管 flow、通道、空闲回收，收回包 | 不碰入站协议（socks5 包头由入站处理） |
| `Outbound` | `Node`（真正拨号）或 `Group`（从成员里选），`pick` 选到节点。`Node::connect` 返回通用的 `Stream`，`connect_packet` 返回报文通道 `Packet` | 不自己建 socket，走 `dial`；分组不拨号 |
| `dial` | 建 TCP/UDP socket、Happy Eyeballs、防回环（`Protect`）；节点的 detour 不经过这里，而是在 `outbound/server.rs` 换成下一跳 | 不决定该连哪个 IP（那是出站的 `resolve` 设置） |
| `Dns` | 两层：`exchange` 回答客户端（完整报文，fake-ip 在本地构造）；`resolve` / `lookup` 给内核要 IP（带来源服务器）。两层共用分流表，都经过 `Server::exchange` 收发。`reverse` 给 Tunnel 反查目标 IP：假 IP 换回域名，真实 IP 给出提示 | 客户端查询暂不走缓存（见第 7 节） |

---

## 5. 约定

1. **所有向外的 socket 都经过 `dial`。** 出站、代理节点、DNS 上游都一样。以后 Android 的 protect 只需要接在这一处。
2. **出站返回 `Stream`，不返回 `TcpStream`。** 协议握手写成"在任意流上进行"（见 `outbound/socks.rs` 的 `handshake`），以后 TLS、detour 才能叠上去。
3. **引用在 `build` 里解析一次。** 新增引用（分组成员、detour、DNS 的 detour）都在这里变成对象，也在这里检查成环。启动和热更新走同一条路径。
4. **规则分两类：终点和修改。** 每条规则恰好一个 `action`，它的 `type` 决定是哪一类：`route`、`hijack-dns`、`reject` 是终点，命中就结束，结果是一个 `Action`，由 Tunnel 执行；新的终点是加一种 `type`、一个 `Action` 分支，加上 Tunnel 里的执行。`override`、`sniff` 是修改类，只改连接的数据（`Metadata`），然后继续匹配，在 Router 里做。路由可以改 `Metadata`，但不碰网络（DNS 解析除外）。详见 6.5。
5. **`Metadata` 只放数据。** 新字段先想清楚它是不是连接本身的信息；执行过程中的状态（比如"是否已尝试解析"）放在执行的那一方（`route.rs` 的 `Context`）。

---

## 6. 以后的设计

这里先写下各项功能的边界。已经实现的在小节里注明（6.1、6.2、6.3、6.6，6.4 的远程规则集，6.5 的 `override` 和嗅探）；还没做的落地时照着做，不提前写代码。

### 6.1 UDP

已经实现，见第 1 节。还没做的：

| 问题 | 设计 |
|---|---|
| detour | 已经实现（[design/layers.md](design/layers.md) 第 4 节）：`Packet` 不用改；socks 的控制连接和发往中继的 UDP 都接到下一跳上，中继地址是 `0.0.0.0` 时用这次连上的服务器地址补全 |
| 流上的通道（UDP over TCP 等） | trojan、vless 共用 `outbound/framed.rs`，做法见 [design/trojan.md](design/trojan.md) 3.3：接收端拥有整条流，`ready()` 同时推进写队列和读帧，不另起写任务；排队的包带着自己的预算（`Held`）；读了一半的帧存在接收端上。以后的 UDP over TCP 照这个做，只要另写帧头的编解码 |

### 6.2 分组

selector、url-test、fallback、load-balance 和健康检查（`health/`）已经实现，完整设计见 [design/groups.md](design/groups.md)。要守住的几条：

| 问题 | 设计 |
|---|---|
| 是什么 | `Outbound` 的一个分支（`Outbound::Group`），路由可以返回它 |
| 在哪里选 | `Tunnel::route` 里 `pick` 一次，得到节点；之后拨号、UDP 通道、目标解析都只用这个节点，不再问分组 |
| `members` | 在 `build` 时展开成有序的成员列表，运行时只做"从列表里选一个" |
| 选中状态 | 运行时按下标，对外（FFI、宿主保存的选择）按 id（`provider/tag`），这样刷新后还能对上 |
| DNS 的 `outbound` 条件 | 指**真正拨号的那个节点**，写分组在 `build` 里报错 |
| 成环 | 在 `build` 里检查，包括没选中的分支；嵌套最多 16 层 |
| 健康检查 | 一个实例一个调度器，`Instance` 启动后才起、停止时第一个取消；`build` 不起任务。`pick` 不等测试、不重新算，自动分组的选择由调度器在结果更新后重算 |

### 6.3 detour

| 问题 | 设计 |
|---|---|
| 放在哪 | 已经实现（[design/layers.md](design/layers.md)）：节点连自己的服务器时多一种"下一跳"（`outbound/server.rs` 的 `Via`）：不是自己建 socket，而是让 detour 选出的出站去连。TLS、传输层是和协议无关的另一层（`outbound/stack.rs`），都可选 |
| 和路由的关系 | detour **直接调用指定的出站**，不再走一遍路由（DNS 也不绕回流量路由） |
| DNS 的 detour | DNS 上游通过注入的拨号能力发查询，DNS 模块本身不依赖出站列表 |
| 内部拨号 | 已经做了：出站拿的是 `session::Dial`（目标 + 可选的入站 + 可选的路由解析结果），正常流量从 `Metadata::dial` 来，健康检查的入站为空。DNS detour 照这个用 |
| 成环 | 节点解析（`server-resolver`，或按分流表选出的服务器）、DNS detour、分组成员、节点的 detour 合成一张依赖图在 `build` 里检查（dns-detour.md 第 3 节、[design/layers.md](design/layers.md) 第 5 节） |

DNS 和出站互相依赖（解析节点要 DNS，DNS 走 detour 要出站），排不成严格的上下层；靠这张图保证不成环。

### 6.4 provider 与热更新

一份配置对应一个 `Tunnel`；整次运行共用的在 `Shared`（第 3 节），已经分开。换配置时用同一个 `Shared` 再建一个 `Tunnel`。

| 问题 | 设计 |
|---|---|
| 构建 | 新配置（手写 + 各 provider 的片段）在旁边完整跑一遍 `build`，得到新的 `Tunnel`。失败就丢掉，继续用旧的 |
| 谁拿着"当前的" | 不能只换 `Instance` 里的那一份：监听循环、`UdpSession`、`EchoSession`、TUN 的 `Judge`、`Control` 都比一份配置活得长。它们改成拿一个能取到当前 `Tunnel` 的句柄 |
| 什么时候取 | 新 TCP 连接、TUN 的新 SYN、新 UDP 映射、新 ping flow、客户端的每次 DNS 查询，各取一次。之后整个过程（路由、嗅探后续判、拨号、转发）用同一个 `Arc<Tunnel>`：`Paused` 里记的是规则的下标，换了一份就对不上。TUN 从 SYN 交到 accept 的判决、直通的 TCP、ping flow 也要带着它。已有连接、映射的每个包都不取 |
| 劫持的 DNS 连接、映射 | 路由归旧的，里面每次查询用当前的 DNS：两件事要分开存 |
| 内部的 DNS 查询 | 跟着发起它的那次操作，不取当前的：依赖图是按一份配置检查的 |
| 已有的 UDP 映射 | 用到结束，里面新的 flow 也用旧的：通道按节点的 tag 共用，两份配置里同一个 tag 可能是不同的服务器 |
| 不能用 `reset` 换配置 | `reset` 是换网，会关掉正在转发的连接和所有外层连接。换配置时旧的 QUIC、gRPC 连接留给旧连接用完，再随旧的 `Tunnel` 回收 |
| fake-ip | 地址池移到 `Shared`，新旧共用一个：复制一份的话，两边会各自回收、把同一个假 IP 发给不同的域名。地址段、容量变了要重启 |
| DNS 缓存 | 第一版跟着配置重建：现在的键是服务器在配置里的序号，换个顺序就会对错。要跨配置留着，键得换成服务器的实际身份（地址、TLS、ECS、detour） |
| 分组的选择、出站模式 | 用户选过的按 id 留着；发布之前按最新的再应用一遍，构建期间的切换不能丢 |
| 健康结果 | 节点的地址、口令、路径都没变才留着，只看 tag 不够。调度器跟着配置走 |
| `dns-inflight`、`probes` | 也是整次运行的上限，到时移进 `Shared`。移的时候保持现在拿名额的顺序：经 detour 时，拨号之前不占着、截断重查之前先还（直连的重查沿用原来的），不然名额少时会互相等死 |
| WireGuard 端点 | 配置没变也不能直接拿来用：它绑着旧配置的 DNS 服务器和 detour。先把"设备"和"这份配置里的绑定"拆开，之前端点变了要重启 |
| 启动和构建分开 | 第一次启动才新建 `Shared`、调 `Tunnel::begin`；之后的构建用现有的 `Shared` |
| 换网 | 还在用的每一份配置都要失效（DNS、`Runtime`），网络代数只加一次 |
| 旧配置的回收 | 不能调 `Tunnel::shutdown`：它等的是整次运行的任务。最后一个用它的连接结束后，还要停掉它的后台任务（`Runtime::shutdown`），只靠 `Arc` 归零不够。内存受限时同时最多一份旧的，还没放完就推迟下一次 |
| 入站 | 第一版不随配置变化（[providers.md](design/providers.md) 第 3 节） |
| 远程规则集 | 和 provider 共用资源层，更新同样是换一整代（[rule-set.md](design/rule-set.md) 第 7 节）。已实现的是前一半：运行中下载候选版本（`resource/remote.rs`），下次启动才换上（`prepare.rs`） |

先开放只改规则、规则集的更新：不动监听、出站和端点，影响面最小，又能把上面的机制都走一遍。

---

### 6.5 修改类规则

`override` 是第一个修改类规则，以后"改了连接、还要继续分流"的功能都照它的样子加：一种新的 action `type`。

**为什么每条规则只写一个带类型的 `action`。** 规则命中后做什么、能写哪些字段、匹配是结束还是继续，都由 `type` 一处决定，读配置的人不用从几个字段的组合里推断。每种 `type` 只收自己的字段（反序列化时 `deny_unknown_fields`），没有意义的组合（改写再劫持、拒绝时还带出站）根本写不出来，用不着在 `build` 里一条条排除。

| `type` | 字段 | 命中后 |
|---|---|---|
| `route` | `outbound`，可选 `override` | 交给出站，结束 |
| `hijack-dns` | 无 | 交给 DNS 模块，结束 |
| `reject` | 可选 `method` | 拒绝，结束 |
| `override` | `target` | 改写目标，继续往下匹配，后面的规则看到新目标 |
| `sniff` | `protocol`，可选 `timeout`、`skip-domain` | 嗅出域名，继续往下匹配 |

`route` 带 `override` 是"改写后直接交出"：条件只按原目标判断一次，命中后改写目标再交给出站，不再匹配后面的规则。端口转发最常见的写法就是这样一条；要让后面的规则按新目标重新分流，就写成单独的 `override` 规则。

约定：

1. **前面的优先。** 已经命中终点的连接，后面的修改碰不到它。
2. **同一项被多次修改，后面的覆盖前面的。**
3. **修改让已有的推导结果作废。** 比如改写目标后，路由时为原目标解析出的 IP 作废，"已尝试解析"的标记也重置，后面的 IP 规则对新目标重新解析（`Context::set_dst`）。新的修改项也要想清楚它会让哪些结果失效。
4. **终点只带和它一起才有意义的修改。** 现在只有 `route` 带 `override`：改写后交出就是端口转发。想先改写再劫持或拒绝，就拆成一条 `override` 加一条终点，让后面那条按新目标匹配。
5. **执行状态不进 `Metadata`。** 修改的是连接本身的数据（目标、嗅探出的域名、IP 策略）；"匹配到第几条"之类的过程状态放在 `Context`。

以后可能照这个样子加的：

| 修改项 | 改什么 | 要注意 |
|---|---|---|
| `override` | 目标 | 已实现。UDP 的 flow 仍按客户端原来的目标记（`tunnel/udp/mapping.rs`），独占一个通道，回包换回原来的目标。fake-ip 反查（路由之前，不是规则）换回域名的 flow 也这样 |
| 嗅探（`sniff`） | 从 TLS SNI / HTTP Host / QUIC Initial 读出域名，补到连接上 | 已实现（[design/sniff.md](design/sniff.md)）。Router 拿不到流：命中 `sniff` 规则时返回 `Verdict::Sniff` 暂停，Tunnel 读首包嗅完再从下一条接着匹配；读到的数据原样交给出站 |
| IPv4/IPv6 策略（README 待定第 10 条） | 这条连接解析时用哪种协议 | 改了以后，已有的解析结果是否作废（约定 3） |
| 预先解析（`resolve`） | 立即解析目标，结果记到连接上 | 和惰性解析的关系：等于提前让 `Context` 解析一次，可以指定服务器 |

### 6.6 ICMP 和 endpoint

ping 走路由规则已经实现（[design/icmp.md](design/icmp.md)，`tunnel/echo.rs`）；TUN 的包级直通和 endpoint 的设计见 [design/icmp.md](design/icmp.md) 第 6 节和 [design/endpoint.md](design/endpoint.md)（WireGuard 等三层端点）。要守住的几条：

| 问题 | 设计 |
|---|---|
| 首包判决 | TUN 的包级 flow（Echo、直通 endpoint 的 TCP，以后还有直通的 UDP）在首包上路由一次、`pick` 一次，结果归 flow 所有；缺 DNS 时扣住首包异步续判，不回落 |
| endpoint 是什么 | 一个运行时，出站侧是普通节点（`Outbound::Node`），开放对端主动访问后同一个 tag 也是入站来源 |
| TUN → endpoint | TUN 的 TCP 包级直通，不经过用户态 TCP 栈（iOS 主路径）。UDP（TUN 的也是）经 UDP 映射进端点的 UDP 通道，Echo 经端点的 ping 后端，都不用用户态栈；TUN 的 UDP 包级直通还没做。用户态 TCP 栈只给 socks / direct 入站的 TCP、经它的 TCP DNS、健康检查和必须先读字节流的 TUN TCP 用 |
| 对端主动访问 | `accept` 在路由之前，出站模式不能扩大它 |

## 7. 已知的简化

| 现状 | 以后 |
|---|---|
| 客户端查询（`Dns::exchange`）不走缓存，每次都转发 | 缓存改成存完整报文，`exchange` 和 `resolve` 共用 |
| 劫持的 TCP DNS 连接上一次只回答一个查询，按顺序来 | 需要时再并发 |
| UDP 每个包一次系统调用（收 `recvfrom`、发 `sendto`），QUIC（hysteria2）也是每个包一次。回环上客户端发得比转发快时，瓶颈是映射任务逐包 `sendto`（实测每秒约 8.4 万个包），回环上按 2 Gbit/s 发 1200 字节的包、目标回显时，direct 收回约 0.5–0.6 Gbit/s；500 Mbit/s 以内不丢包。Apple 上没 connect 的 socket 每次 `sendto` 比 connect 过的 `send` 多约 2.7 万条指令（每个包都要选路由、源地址），收一个包也多约 1.1 万条：独占的 direct 通道 connect 了，共用的通道要发往很多地址，没法 connect | 可选：Apple 平台用 `recvmsg_x` / `sendmsg_x` 一次收发一批（Linux 对应 `recvmmsg` / `sendmmsg`，是公开接口）。代价：Apple 的这两个是未公开的内核接口，ABI 可能随系统变，要按系统调用号调用（不引用私有符号）、调用失败时退回逐包收发；在 Network Extension 里对未 connect 的 socket 批量收可能收不到，要另行验证。iOS 经 App Store 分发，有审核风险，不开；macOS 不经 App Store 分发，以后可以只在 macOS 上开 |
| UDP 经过上游 socks5 时，每个会话、每个来源、每个出站单独做一次 UDP ASSOCIATE（多一条 TCP 控制连接） | 不打算跨来源共用：普通 socks5 的 UDP 回包不带客户端标识，没联系过的地址发来的包（EIF）分不出该给谁 |
| UDP 的映射名额、缓冲预算全内核共用，不分客户端：一个客户端用很多源端口就能占满所有映射 | 有了用户/客户端的概念再按它分额度 |
| ws、hysteria2 不传半关闭：本地关了写方向就关掉整个连接（[design/trojan.md](design/trojan.md) 3.1、[design/hysteria2.md](design/hysteria2.md) 第 3 节），关了写方向之后才回复的服务收不到回复。只关写方向、等下行的话，要等客户端先关的服务会让连接一直占着名额 | 真遇到需要半关闭的服务再看 |
| trojan 的请求头在连接时就单独发出（不等第一段数据合成一个 TLS 记录），多一个小记录；开了 ws early data 时已经和第一段数据一起发（[design/tls.md](design/tls.md) 第 4 节） | 需要时等第一次写、再用计时器兜底 |
| TLS 只信任内置的 Mozilla 根证书（或者配置的 `trusted-certificate`、指纹），不跟随系统的信任设置（企业 CA） | 需要时接各平台的系统验证（Apple 的 SecTrust、Android 要宿主配合），见 [design/tls.md](design/tls.md) 1.1 |
| `udp-buffer` 只管排队中的包和 QUIC 嗅探收下的数据。收包缓冲每个线程一块（`dial::with_scratch`）：报文通道先 `PacketRecv::ready` 等到可读，再 `try_recv` 收进这块缓冲、马上复制进排队的包，等待时不占缓冲。所以通道、socks5 关联、在途的 DNS 查询都不再各带一块 64 KiB（一个映射加一个 direct 独占通道约 8 KB；socks 通道还多一条控制连接）。trojan 通道读了一半的大帧（超过 2 KiB）先申请 `udp-buffer` 额度；TLS（BoringSSL 的收发缓冲，写合并层最多四条记录，flush 发完后还掉）、ws 的写缓冲（最多四个 16 KiB 的帧，flush 发完后还掉）算连接本身的成本，不进预算：排队的包写进 TLS 层就还了额度，底层发不出去时积压在 TLS 库里 | trojan 通道的实际内存要在真机上测，必要时调小 `udp-channels` |
| 内核自己的解析（路由、拨号）里相同的并发查询已经合并（`dns/flight.rs`），要上游回答的客户端查询（`Dns::exchange`）还是每个都原样转发，各占一个 `dns-inflight` 名额（fake-ip 在本地回答，不占） | 需要时按问题合并客户端查询（应答的 ID 要换回各自的） |
| TUN 的 TCP 转换记录在连接结束后还要隔离一段时间（防止旧连接迟到的包被当成新连接的）：看到完整收尾（两边的 FIN 都被确认，或者 RST）的隔离本机 TIME_WAIT 那么久（Apple 30 秒、Linux 60 秒、Windows 120 秒），没看到的 5 分钟。个数只受端口空间（约 5.5 万）限制，不受 `tcp-connections` 限制；用完时新连接的 SYN 回 RST | 内存紧时再加上限 |
| 上游 socks5 回复的 UDP 中继地址是域名时不支持 | 用 `server-resolver` 解析 |
| direct 入站监听 `0.0.0.0` 时，UDP 拿不到客户端实际发往的 IP，目标记成 `0.0.0.0:端口`，回包从系统选的地址发出 | 需要时用 IP_PKTINFO 拿目标地址、按它回包 |
| TUN 写网卡在收包循环里就地写，没有单独的写任务：网卡写满时（Windows 的 tun-rs 会重试最多约 5 秒）两个方向一起停；写失败、系统的队列满了（ENOSPC、ENOBUFS）只丢那一个包，计数后限频报汇总 | 真遇到写阻塞拖慢收包时再拆出写任务 |
| Windows 上 direct 还不能 ping（回不可达） | 用 IP Helper 的 `IcmpSendEcho2Ex` / `Icmp6SendEcho2`，要能取消、限制在途数，见 [design/icmp.md](design/icmp.md) 第 5 节 |
| 自动路由、tproxy 时换了网（默认网卡或者它的地址变了，[design/network-change.md](design/network-change.md)），已有的 TCP 连接和 UDP 映射全部关掉，客户端重连时走新网卡；正在建立的 TCP 连接不打断（有自己的时限），连上之后一开始转发就关掉：连接登记时记下网络的代数，登记之后换过网就不再转发 | 不打算迁移连接 |
| 内核自己的解析（路由、直连拨号）不过滤落在 fake-ip 地址池里的结果：上游本身是另一个 fake-ip 系统（比如路由器上的代理）时，这类地址经物理网卡出去是能用的。但桌面上不开 `auto-route`、手动把同一网段路由进本机 TUN 时，direct 拨这种地址会绕回本机，被当成映射表里别的域名。客户端查询的应答落在池里时回答 SERVFAIL | 两个 fake-ip 系统叠在一起时，地址池要错开 |
| fake-ip 映射表不落盘，重启后靠随机起始代数让旧地址多半变成 miss（README 第 7 节第 8 条） | 需要时持久化（发号前先落盘预留一段代数） |
| fake-ip 的 UDP flow 独占通道（回包要换回假 IP），失去跨目标的 EIM，经过 socks5 时每个 flow 多一次 UDP ASSOCIATE；回包的发送方一律是"假 IP:原端口"，对方换端口回复的协议（TFTP）不通 | 需要时按 flow 记下对方实际端口 |
| fake-ip 对 HTTPS / SVCB 回答空结果，丢掉了 ECH 和 HTTP/3 提示 | 需要时改成去掉地址提示、保留其余参数 |
| real-ip 反查同一个 IP 后写覆盖，CDN 共用 IP 时提示可能是别的域名 | 只是提示；需要时再加歧义标记 |
| TCP 连接没有空闲超时，只开了 keepalive（5 分钟后开始探测，间隔 75 秒）：两个方向都开着、对方还在只是不说话的连接一直占着名额。半关闭以后（一个方向读完了，比如远端已经关了、本地客户端却不关也不写）两个方向连续 60 秒没有一个字节就结束（`tunnel/relay.rs` 的 `HALF_CLOSE_IDLE`，从最后一次进展算 60 到 120 秒），记成 `idle`。60 秒照的是 Linux 连接跟踪对半关闭（CLOSE_WAIT）的默认时限，经过它做的 NAT 时沉默更久本来就可能断；RFC 5382 把半关闭算作建立着的连接、要 NAT 空闲两小时以上才丢，这里为了早点还名额取短的。代价是半关闭以后一分钟以上不说话的用法会被切断，比如发完请求就关写方向、服务端很久才回（`nc -N` 接慢服务）。切断时客户端还在等数据（发给它的方向没完成），入站用 RST 关，客户端看到连接被重置，不会把截断的回复当成完整的；远端已经结束、客户端收到过 FIN 的照常关闭，客户端之后再写会收到 RST | 需要时按入站加空闲超时 |
