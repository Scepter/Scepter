# Endpoint（WireGuard 等三层端点）

状态：B1a、B1b、B2 已实现（`outbound/wireguard/` 端点运行时、`inbound/tun/through.rs` TUN 的 TCP 包级直通、`outbound/wireguard/stack.rs` 非 TUN 来源 TCP 的用户态栈（smoltcp）、`inbound/endpoint.rs` 对端主动访问）。已和一个独立实现的 WireGuard 端点互通：出站 UDP、出站 TCP（1 MB 往返校验）、对端主动访问的 TCP / UDP。B2 这一版只接受发给端点自己内层地址的 flow（再用 `override` 转到本机、局域网服务）；拿端点当出口转发到别的地址还没做。包级直通现在只有 TUN 的 TCP：TUN 的 UDP 和别的入站一样经 UDP 映射进端点的 UDP 通道，Echo 经端点的 ping 后端（第 5 节的表）。内层 UDP 不分片（超过 MTU 丢）。隧道里回来的路径 MTU 错误（Fragmentation Needed、Packet Too Big）按引用的原包找到 TUN 直通的 TCP 连接，换回客户端的样子写回网卡；用户态栈（smoltcp）不做路径 MTU 发现，UDP 通道也不回传 ICMP 错误。

实现上和 boringtun device 一致的两点：所有握手包先过一个整个运行共用的限速器（每秒 100 个后要求 cookie），对端主动的握手按公钥认出对端（不挨个对端试）；发出的明文补零到 16 字节的倍数（不超过 MTU）。

普通出站（socks、trojan）是**连接级**的：客户端发起一条连接或一个 UDP flow，出站替它连到目标，只有客户端能发起。WireGuard 这类是**三层的**：它收发的是任意 IP 包，自己有内层地址，对端也可以主动发流量过来。这篇定下这类东西在 scepter 里叫什么、怎么配、流量怎么走。

术语：**endpoint**，可收发内层 IP 流量的网络端点。第一个是 WireGuard，以后可能还有别的。

---

## 1. 几种做法

- **只当出站**：拨号和 UDP 下面接一个用户态 IP 栈。这已经是一个完整可用的阶段。
- **单独的一类配置**：顶层 `endpoints`，独立注册和生命周期。它同时是出站：路由、分组都能用它的 tag；对端发来的连接打上它的 tag 当入站交给路由。
- **包级路径**：TUN 的首包判给 endpoint 后，IP 包经过地址转换直接交给 WireGuard，不经过用户态 TCP 栈。
- **用户态栈的组成**：Noise 协议用 BoringTun，TCP 用 smoltcp，缓冲大小由调用方给。

scepter 三样都要，分阶段做（第 8 节）。

## 2. "双向"拆成三件事

用户最初的理解（"双向的、子网式的，能当入站也能当出站"）是对的，但要拆开：

1. **对端的回包**：属于本机已经发起的 TCP、UDP、Echo。即使只当出站，也必须收。
2. **对端主动新发起的业务流量**：这才是路由里的 `inbound: office-wg`。要不要接受单独配置（`accept`，第 6 节），默认不接受。外层的 `listen-port` 只决定在哪里收密文。
3. **子网**：WireGuard 的 `allowed-ips` 决定一个对端承载哪些内层**目标**地址，以及从它收到的包允许用哪些内层**源**地址（双向校验）。它不等于开放本机服务、改系统路由、允许对端借本机上网。

## 3. 配置

```yaml
endpoints:
  - tag: office-wg
    type: wireguard
    address: [10.77.0.2/32, "fd77::2/128"]   # 本端的内层地址
    private-key: "<本端私钥>"
    server-resolver: bootstrap                  # 解析对端外层域名用（purpose=node）
    mtu: 1420
    peers:
      - server: "wg.example.net:51820"         # 握手的外层 UDP 地址
        public-key: "<对端公钥>"
        allowed-ips: [10.77.0.0/24, "fd77::/64"]
        # pre-shared-key、keepalive 可选

outbounds:
  - { tag: direct, type: direct }

groups:
  - { tag: office, type: selector, members: [office-wg, direct] }

dns:
  servers:
    - { tag: bootstrap, address: "udp://223.5.5.5" }
    - { tag: office-dns, address: "udp://10.77.0.53", detour: office-wg }
  rules:
    - { match: { domain: "+.corp.example" }, server: office-dns }
  final: bootstrap

route:
  rules:
    - { match: { domain: "+.corp.example" }, action: { type: route, outbound: office } }
    - { match: { ip-cidr: [10.77.0.0/24, "fd77::/64"] }, action: { type: route, outbound: office-wg } }
  final: direct
```

**命名。** 叫 `endpoints:`；`interfaces:` 会让人以为一定建系统网卡，`tunnels:` 和内核的 `Tunnel` 重名，`subnets:` 表达不了单主机对端。准入字段叫 `accept:`（第 6 节）：只约束对端**主动新建**的 flow，`ingress` 容易被理解成回包也要准入。

**三层决定互相独立：** scepter 的路由规则决定走不走 `office-wg`；endpoint 按**真实内层目标 IP** 最长前缀选对端（没有匹配的对端就报"没有路由"，不退到 direct；`allowed-ips: 0.0.0.0/0` 也只影响这一层）；系统决定加密后的 UDP 怎么到 `wg.example.net`。反方向：内层源地址按全部对端的 `allowed-ips` 做最长前缀匹配，**匹配到的对端必须就是认证的这个对端**（A 配 `/8`、B 配其中的 `/24` 时，A 发来的源地址落在那个 `/24` 里的包要丢掉，只查"属于 A 的某个前缀"会放过它）。这个检查在查回包、`accept` 之前。第一版只支持主配置里的静态对端，不同对端声明完全相同的前缀时报错。

## 4. 在 scepter 里是什么

**独立配置，一个运行时，两边复用。** `Instance` 持有每个 endpoint 的一个运行时（密钥、对端表、外层 socket、握手、重连、停止）。它对路由暴露一个普通的出站节点（`Outbound::Node`），所以 `pick()`、连接表的链、分组都照旧；开放对端主动访问后，再以同一个 tag 注册成入站来源。不为两个方向各建一个设备、各绑一次端口。

- endpoint 的 tag 同时占入站和出站两个名字空间，加载时检查和已有的入站、节点、分组重名。
- 可以引用它的地方：路由规则的 `outbound`、`final`、`route.global`、分组的 `members`、DNS 的 `detour`。`route.direct` 仍只接受 `type: direct` 的节点。
- 健康检查照旧经过节点实际拨 TCP：握手成功不代表目标服务可达。
- 解析**对端外层域名**是 `purpose=node`，用 `server-resolver` 或分流表；"DNS 经过它 → 它又靠这个 DNS 解析对端"加入现有的依赖图判环（[dns-detour.md](dns-detour.md) 第 3 节）。
- 外层 UDP 默认从受保护的物理网卡直接发出（像 direct 一样经 `Protect`）；写了 `detour` 时经那个出站的报文通道发出，
  路径一次运行选一次，和 `listen-port` 不能同时写（[layers.md](layers.md) 第 8.3 节）。
- 本机的外层 socket 调大内核缓冲：桌面收发各 4 MiB，手机收 2 MiB、发 1 MiB（系统默认 macOS 收约 768 KiB、发 9 KiB，Linux 约 208 KiB）。所有内层流共用这一个 socket，对端一次可以发出所有内层窗口加起来那么多，收包任务一时没跟上时由内核接住，不整批丢掉再等内层 TCP 超时重传（最少 1 秒）。手机上内核缓冲不算进扩展进程的内存。

## 5. 流量怎么走

一个 endpoint 节点有三种能力，按来源分别用：

| 来源 | 走法 | 需要用户态 TCP 栈吗 |
|---|---|---|
| **TUN 的 TCP**（SYN 直接判给它的，iOS 上被 TUN 接管的主要流量） | **包级直通**：首包判给它后，内层源地址和源端口改写成 endpoint 的地址和它分的端口，直接加密发出；回包反向改写写回 TUN（[icmp.md](icmp.md) 第 6 节的首包判决） | 不需要 |
| TUN 的 UDP，socks、direct 入站的 UDP，经它的 UDP DNS | 和别的出站一样经 UDP 映射；端点给每个通道分一个本地端口，自己组内层 IP/UDP 包，回包按端口交回通道（下面「UDP 通道」），对外是现有的报文通道（`PacketSend` / `PacketRecv`）。TUN 的 UDP 设计上也该走包级直通，还没做 | 不需要 |
| TUN 的 Echo、经它的 ping | 端点自己分 Echo ID、组 Echo 包，回包按 ID 交回（[icmp.md](icmp.md)） | 不需要 |
| socks、direct 入站的 TCP，必须先读字节流的 TUN TCP，经它的 TCP DNS，健康检查 | 用户态栈建内层 TCP 连接，返回现有的 `Stream` | 需要 |

**为什么包级直通是主路径。** 走用户态栈的话，TUN 的一条 TCP 被拆成两段：客户端到本机系统栈 accept 的一段，WireGuard 内用户态栈到目标的一段，scepter 中转字节，多一份窗口、缓冲和任务。直通时客户端和远端还是同一条 TCP，scepter 只维护转发状态。量级：现在每条 TCP 的转发基线约 20 KiB（apple/bench）；用户态栈每条连接至少还有收发各 32 KiB 的缓冲（下面「缓冲和窗口」），iOS 受限档 192 条连接就是 12 MiB 起，而项目给 iOS 受限档定的内存预算约 50 MB。具体省多少要真机测（footprint、CPU、吞吐、直通命中率），不在设计里承诺"翻倍"。

**直通要处理的：**

- **fake-ip**：iOS 范本给普通域名发假 IP。即使没有 `ip-cidr` 规则，"假 IP → 域名 → 规则命中 WireGuard"也缺一个能写进 IP 头的真实目标地址：扣住首包，按出站的解析设置异步取**同族**地址，检查 lease，再装转换表（目标地址也要双向改写）。不能回落到 accept，否则主路径绕开了最常见的流量。
- **转换表**：多个来源可能同源端口，两个假 IP / override 目标可能落到同一真实地址；保留源端口、Echo ID，冲突时重新分配，正反向索引一起装。直通和用户态栈共用同一个 WireGuard 地址时，共用或划分本地端口 / ID 空间。对端发来的包按这个顺序分派：先查精确的反向 flow；再查允许 EIF 的 UDP 映射（已认证对端从没联系过的地址、端口发往已有映射的包，照现有的 EIF 语义交给原客户端）；最后剩下的才是真正的新流，交给 `accept`。没匹配上的 TCP ACK / RST、Echo Reply、ICMP 错误都不建新流。UDP 保持现有的 EIM / EIF 和 fake-ip、override 独占映射的语义。
- **MTU**：TUN 的 MTU（桌面默认 9000，Apple NE 默认 4064）可能远大于 WireGuard 内层能承载的（示例里的 1420）。要处理 IPv4 DF / 需要分片、IPv6 Packet Too Big。远端或路径上发回的 ICMP 错误（Fragmentation Needed、Packet Too Big 等）先按它**引用的原包**查 flow，匹配上就把引用里的地址、端口 / Echo ID 换回客户端看到的样子、更新校验和再写回 TUN，否则客户端收到了 PTB 也归属不到连接，大包照样卡住。只测小 ping 和短请求会得到"能连上、大响应卡死"的实现。
- **运行**：直通的连接、用户态栈、UDP 通道都绑在建立时核对过路径的那次运行上：运行结束（换网、停止、外层断了被作废）以后它们的包发不出去，不会悄悄发进之后新启动的运行（新运行的 detour 路径可能不一样，连接表、回环检查都没按它判断过）。直通的连接在下一次清理（每秒一次）时给客户端发 RST、连接表记成出错，客户端重连时按新的运行重新判；UDP 通道随运行一起关掉，映射下一个包重新建。
- **连接表和统计**：一个 flow 一条。TCP 看到 SYN 不算建立，确认握手后才 `active`。FIN 按方向记：一方半关闭后另一方向还要继续转发，双向都关了（或关闭超时）才释放映射；RST、过期、宿主关闭立即终止。释放后旧元组还要防迟到包命中新的一代。裸包上的 TCP 重传会重复带载荷，转发字节的口径要单独写清（含重传的单列）；现在直通按每个包的载荷记，重传的也算在里面，没有单列。包级 flow 也受 `tcp-connections` 等上限约束，半开的另设上限，不能绕开 listener 就绕开了 `limits`。

**用户态 TCP 栈（`outbound/wireguard/stack.rs`）：**

- **拥塞控制**用 smoltcp 0.14.0 的 fork（git 子模块 `third_party/scepter-tcp`），每个 socket 选 CUBIC。外层 UDP 不管拥塞，内层 TCP 发送和组段时都要从拥塞窗口扣掉在途量，smoltcp 从 0.14 起才这样做。丢包后支持快速重传（一次一段）和超时重传，暂不按 SACK 重传。
  - 握手确定 MSS 后，按 [RFC 6928 第 2 节](https://www.rfc-editor.org/rfc/rfc6928.html#section-2) 算**初始窗口**，MSS 为 1380 字节时是十段。**慢启动**按新确认的字节数涨窗口，单次确认最多让窗口翻倍，涨到慢启动阈值（`ssthresh`）为止。即使对端合并确认（如 GRO 后一轮只回一个 ACK），发满窗口时每轮仍能翻倍。`wgstack` 模拟上传时，正常握手后发完 100 KB 要 4 轮，350 KB 要 5 轮，1 MiB 要 7 轮。
  - 进入**拥塞避免**后，CUBIC 按这次新确认的字节数占窗口的比例，计算 Reno 友好窗口 `w_est` 和三次曲线各自的增量（[RFC 9438 第 4 节](https://www.rfc-editor.org/rfc/rfc9438.html#section-4)）。`wgstack` 在 RTT 为 50 毫秒时模拟丢一段，快速重传后窗口从 40 段降到 28 段。逐段确认和整轮确认都在 23 个 RTT 内恢复到 40 段，每轮发送量相差不到一段。
  - **握手时**的初始 RTO 是 1 秒。SYN 或 SYN-ACK 超时重传仍按指数退避，数据从一段起步，保留初始的高 `ssthresh`（[RFC 5681 第 3.1 节](https://www.rfc-editor.org/rfc/rfc5681.html#section-3.1)）。此时数据 RTO 至少为 3 秒，取得新的 RTT 样本后再重算，最小 1 秒（[RFC 6298 第 5.7 条](https://www.rfc-editor.org/rfc/rfc6298.html#section-5)）。原来把 SYN 占的一个序号当成在途数据，导致 `ssthresh` 降到 2048 字节。`wgstack` 模拟 SYN 重传一次、每轮只回一个 ACK，发完 1 MiB 从 83 轮降到 10 轮，不计握手。
- **缓冲和窗口**：每条连接的收发缓冲就是它的窗口，单条连接的吞吐不超过 窗口 / RTT（32 KiB 在 30 ms 时约 8.7 Mbit/s，100 ms 时约 2.6 Mbit/s）。smoltcp 的缓冲建 socket 时给定、之后不能变，所以按建连时栈里已有的 socket 数（连着的、在监听的、在关的，加上同时正在建的）分档（每个在用的端点每次运行一个栈，分档在栈里算）：少于 4 个时给最大值，之后 socket 数每翻一倍减半，最小 32 KiB。最大值是 `limits.relay-buffer` 的 16 倍、最多 4 MiB：桌面 1 MiB（30 ms 时约 280 Mbit/s），受限环境 256 KiB（50 ms 时约 42 Mbit/s）。这是窗口给的上限。握手和数据都没丢包时，拥塞窗口通常从十段起每轮翻倍，七八轮涨满 1 MiB、五六轮涨满 256 KiB。大于 64 KiB 时 SYN 带窗口缩放，通告的窗口就是整个接收缓冲。
  - 内存按分到的最坏情况算：`vec![0; n]` 是 calloc，没写过的页不占物理内存，但接收环是转着写的，收过一整环数据的连接整个环都被写到；分配器复用别人释放的大块时 calloc 还要整块清零。分档后，每个栈比每条都给 32 KiB 多出的总量（每个方向）：桌面约 10 MiB（1 MiB、512 KiB 各 4 个，256 KiB 8 个，128 KiB 16 个，64 KiB 32 个，一共 12 MiB，原来这 64 条是 2 MiB），受限环境约 1.5 MiB（256 KiB、128 KiB 各 4 个，64 KiB 8 个，一共 2 MiB，原来 0.5 MiB）；收发两个方向翻倍。连接再多，后来的都是 32 KiB，和以前一样。`relay-buffer` 调到 256 KiB 以上（最大值到顶 4 MiB）时，每个栈每个方向多出约 56 MiB。
  - 取舍：受限环境（iOS 的 NE 约 50 MB）只让每个栈最先的几条连接有 256 KiB 的窗口，每个栈多出约 3 MiB，在 TCP 名额（192）和关闭中的连接本来就占着的十几 MiB 之外（多个端点时见下面「最坏内存」）；桌面给到 1 MiB，每个栈最坏多约 20 MiB。代价是窗口在建连时就定了：栈里已经有很多连接时新建的大流只能拿到小窗口。真正按需增长（传数据时才长大、空闲时缩回、全局预算超了先缩窗口）要改 smoltcp 的缓冲模型，这一版不做。
- **关闭中的连接**：连接 drop 后正常关（FIN），30 秒没关完 RST；它已经还了 `tcp-connections` 名额，收发缓冲却要等关完才放。所以每个栈在关的条数另有硬上限：`tcp-connections` 的四分之一，至少 16（桌面 256，受限环境 48）。最坏的时候在关的正好是分到大缓冲的那些：受限环境每个栈约 6 MiB（48 条），桌面约 36 MiB（256 条；以前每条固定 32 KiB 时是 16 MiB）。满了新进来一条时，最早开始关的那条马上从协议栈删掉、缓冲还回去，不等它关完也不等 RST 发出；它的本地端口再登记 30 秒才还，对端这期间发来的包（数据、FIN 的重传）照样交给协议栈，协议栈找不到连接回 RST，不在分派时被悄悄丢掉（被挤掉时 FIN 可能都还没发出去，对端只能等自己重传到超时）。RST 关闭的连接一样算在里面。驱动来不及推的时候连续 drop 很多条也不会超。上限按栈算、不全实例共用：一个端点的对端迟迟不确认关闭，不该把别的端点正在关的连接挤掉（挤掉的连接发送环里没发完的数据就丢了）。
- **最坏内存**：分档和在关上限都是每个栈各算一份。每个在用的端点一个栈；换网时旧运行的栈在驱动停下时就删掉在关的连接，还开着的连接在转发发现出错、丢掉连接时释放，新旧两份只短暂叠在一起。`tcp-connections` 是全实例共用的，所以 k 个端点都在用时，用户态栈的收发环最坏是：受限环境 (192 + 48k) × 64 KiB + 3k MiB = 12 + 6k MiB（一个端点 18 MiB，三个 30 MiB），这些连接各自的转发缓冲（192 × 2 × 16 KiB = 6 MiB）另算；桌面 (1024 + 256k) × 64 KiB + 20k MiB = 64 + 36k MiB（一个端点 100 MiB，以前每条固定 32 KiB 时 80 MiB）。要让分档的大缓冲名额和在关上限全实例共用，得把计数从各端点拿出来统一管，在关的还要能跨栈挤掉最早的那条（会碰到上面说的不该挤别的端点的问题），这一版没做；常见配置只有一两个端点在用。
- **驱动**：smoltcp 推一次接口要把所有 socket 过一遍（找 socket、出包、算下一次的时间都是线性的），所以隧道交回来的包一次取一批（最多 64 个）再推，同一条连接这一批收到的几段只回一个确认；要发的包写进一块复用的缓冲，不每段分配。连接读走数据时，只在读之前接收窗口已经不到一半时才叫驱动推（这时 smoltcp 才会发窗口更新）；写入时每次都叫，不然新数据要等对端确认才发出，等于又开了 Nagle。驱动只按 smoltcp 要的时间（重传、延迟确认、保活）和在关的连接的期限（被挤掉的连接到时候还端口）定时醒，栈里没有要计时的 socket 时一直睡（以前至少每秒醒一次，栈一旦建过就一直这样醒到运行结束）。端点自己的计时器任务仍然每 250 毫秒醒一次：BoringTun 的 `Tunn` 只在 `update_timers` 里更新它的"现在"，收发包记下的时间都取自它，也没有接口告诉外面下一个期限，少调就会让握手、保活提前或错乱；要按期限醒得换掉这一层（自己写 Noise 的计时器）。
- **时钟**：协议栈的时间是从建栈起的单调时钟，不用 smoltcp 默认读的系统墙上时间，系统时间被调整时重传、超时、保活的计时不受影响。

**UDP 通道（socks、direct 入站的 UDP，DNS；TUN 的 UDP 现在也走这里，还没有包级直通）：** 节点自己组内层 IP/UDP 包，回包按本地端口分给通道。每个通道最多排 64 个回包，排着的回包占 `limits.udp-buffer` 预算：先占队列里的位置、再拿预算、最后才复制载荷，预算不够就丢、记进 `udp_buffer_rejects`，所有通道加起来不会超出预算。

## 6. 对端主动访问（双向）

```yaml
endpoints:
  - tag: office-wg
    # ……同上
    listen-port: 51820                  # 外层 UDP 监听（让对端能主动握手）
    accept:                             # 允许对端主动新建哪些内层 flow，默认空（都不允许）
      - { network: tcp, port: 8443, source: 10.77.0.0/24 }   # source 是对端那边的内层源地址

route:
  rules:
    - match: { inbound: office-wg, network: tcp, port: 8443 }
      action: { type: route, outbound: direct, override: "127.0.0.1:8443" }
```

- 解密、校验内层源地址后，先分出属于已有 flow 的回包；剩下的才是新 flow，先过 `accept`，再以 endpoint 的 tag 和对端身份进入 `Tunnel` 路由。
- 一条准入里字段之间是"且"、列表内是"或"，没写的字段不限制；写成空列表（`source: []`）是配置错误，免得被误读成"谁都不行"。
- **`accept` 在路由之前，三个模式都不能扩大它。** 如果只靠路由规则 `type: reject` 拒绝对端拿本机当出口，用户一切到全局 / 直连（reject 不生效，[reject.md](reject.md) 第 3 节）边界就没了。
- 通过准入后，普通路由照常遵循模式。选回同一个 endpoint 的流量要拦住（回环）。访问本机环回、转发到局域网、当出口节点，都要明确配置。
- 现在 TUN 的"改写 SYN → 写回网卡 → 系统 listener accept"依赖系统网卡和反向转换；内存里解密出的包没有这条返回路径，直接用 `Stack::tcp` 会丢掉入站和对端归属。所以对端主动的 TCP 要用户态栈 accept（依赖 B1b）。

## 7. 和其他设计的关系

- **provider**：第一版 provider 只提供普通节点，不提供 endpoint（[providers.md](providers.md)）。endpoint 持有私钥、监听端口和长期的对端状态，不能随一次订阅刷新再建一份同端口的设备。热更新时配置相同的复用同一个运行时；撤销对端、换密钥要明确终止旧授权。端口交接、失败回滚、撤销都定义好之前，不开放 endpoint 热更新（[architecture.md](../architecture.md) 6.4）。
- **模式**：endpoint 的出站侧就是普通节点，按 [mode.md](mode.md) 替换；`accept` 不受模式影响（上一节）。
- **ICMP**：Echo 经 WireGuard 时内层源是 endpoint 的地址，回复按转换表换回（[icmp.md](icmp.md)）。

## 8. 分期

| 阶段 | 范围 | 依赖 | 主要风险 / 验收 |
|---|---|---|---|
| **B1a：TUN → WireGuard 直通**（iOS 主路径） | 顶层 `endpoints:`、单运行时、受保护的外层 UDP；TUN 的 TCP SYN 判给它时走包级直通，含有界的 DNS 等待、双向转换、MTU、连接表（UDP、Echo 现在经 UDP 通道和 ping 后端，包级直通还没做）；已有 flow 的回包可用，对端主动的新 flow 默认不收 | A1 的首包判决骨架（[icmp.md](icmp.md)）；WireGuard 设备本身可以并行开发。**不依赖用户态 TCP 栈** | 真机对比 footprint、CPU、吞吐、直通命中率，用现有的 fake-ip 范本；重传、半关闭（客户端发 FIN 后仍能收到完整响应）、端口冲突、PMTU（大响应、ICMP 错误归属）、关闭后迟到的包、`allowed-ips` 重叠时的源地址校验。**发布前必须有 fake-ip 的异步目标解析和 MTU 处理**。示例里 DNS 的 `detour: office-wg` 要到 B1b 才能用 |
| **B1b：用户态栈** | 按需启动、小缓冲的用户态栈：socks / direct 入站、必须先读字节流的 TUN TCP、DNS detour、健康检查；和 B1a 共用设备、身份、端口分配 | B1a 的运行时 | 总缓冲有上限；DNS 引导不成环；包 / socket 回包分派正确。**对外宣称"WireGuard 可以当通用出站"要等 B1b**；只有 B1a 时，字节流来源选到它明确报错 |
| **B2：受控双向** | `listen-port`、`accept`（路由前、不受模式影响）、以 tag / 对端身份进入路由、用户态 accept、回包原路返回 | B1a 的反向分派、B1b | 回包和主动新建分清；切模式不扩大准入；同 endpoint 回环；同地址不同对端不串；对端撤销、换网、停止都收干净 |
| 以后 | 带控制面的覆盖网络（ACL、子网发布 / exit node）、系统网卡模式、provider 热替换 | | 各自的生命周期和权限 |
