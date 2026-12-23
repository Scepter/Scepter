# DNS 上游的 detour：查询本身从哪个出站发出

[dns-transport.md](dns-transport.md) 做了 TCP、DoT、DoH、ECS，查询都从本机直接发出。这一篇让一台 DNS 服务器的查询经过
一个出站（节点或分组）发出去，比如国外的 DoH 走代理（[README.md](README.md) 4.1 的 `detour`）。

---

## 1. 配置

```yaml
dns:
  servers:
    - { tag: local, address: udp://223.5.5.5 }                          # 不写 detour：本机直接发
    - { tag: remote, address: https://1.1.1.1/dns-query, detour: proxy } # 经过分组 proxy
    - { tag: g, address: tls://8.8.8.8, tls: { server-name: dns.google }, detour: hk }  # 经过节点 hk
```

- `detour` 写出站的 tag：direct、socks、trojan、hysteria2、WireGuard 节点，或者分组。`detour: direct` 就是按 tag 找那个 direct 出站（和不写一样直连，
  只是走它）。不写时用实例的 `Dialer` 直接发，不需要有名叫 direct 的出站。
- 不存在的 tag 加载时报错；fake-ip 不能写 detour。上游地址还是只能写 IP（域名地址、bootstrap 以后再说）。
- detour 失败（代理连不上、认证失败）就是这次查询失败，不退回直连。

## 2. 每次交换选一次节点

- 真的要问上游时（缓存没命中、没有合并进别人的查询），对 detour 调一次 `Outbound::pick()`，得到实际拨号的节点（叶节点）。
  这次交换里的借连接、UDP 重发、旧连接重拨、截断后的 TCP 重查都用这个节点。分组之后切换选择，只影响之后的交换。
- `pick()` 算"用到"分组：DNS 的查询会唤醒空闲的自动分组去测速，load-balance 每次交换轮转一次。
- 合并的查询（flight）由哪个等待者、或者推动它的任务（`dns/flight.rs`）轮询都可能，所以"算不算用到"按**发起者**定：建合并查询时记下发起者的标记，
  整个共享的 future 都在这个标记下跑（A/AAAA、ECH 两种都是）。
- **健康检查的探测里不算**：探测（`dns::quietly`，tokio 的 task-local）里经 detour 选分组时只读当前的选择（`Outbound::peek`），
  不刷新活跃时间、不轮转。不然会自己维持下去，而且依赖图完全没有环：`G = url-test[direct]`，测试网址是域名，direct 解析它问的
  DNS 服务器 S 又经过 G。每轮探测都会"用到" G，业务停了 G 也一直在测。
- DNS 查询失败（超时、SERVFAIL、证书错）不标记节点不可用，节点好坏还是只看健康检查。
- 缓存和合并的键不变（服务器、域名、类型）：切换分组后，缓存里还是经过旧节点查到的结果，到期才重查。要按出口分开 DNS 结果，
  配两台 tag 不同的服务器。

## 3. 构建和环

顺序不变：`Dns::new` → `build_outbounds(&dns)` → **绑定 detour、检查环** → `Tunnel::new`。

- `Tunnel` 改成持有 `Arc<Dns>`。DNS 内部记一个指向自己的 `Weak`：经代理拨号时要把 `&Dns` 交给 `Node::connect`
  （节点解析自己的域名、查 ECH），而发查询的 future 要放进合并查询里，必须是 `'static`，不能借用。
- DNS 服务器**弱引用**它的 detour，由 `Tunnel` 强持有这些出站（只被 detour 引用的节点也要活着）。不能强引用：出站强引用着
  DNS 服务器，而且依赖图没有环也不代表 Arc 没有环，比如 `remote` 的 detour 是 `direct`、`direct` 的 `resolve.server` 是 `remote`
  （经过 direct 发查询时目标是 IP，不用解析，所以不算依赖的环）；被动健康记录里也存着节点。
- 先检查环，再绑定。
- **深度上限**：DNS 拨号依赖最多经过 8 台 DNS 服务器（DNS → 节点 → DNS → ……），超过时加载报错
  （`DNS 拨号依赖太深：从 DNS `d0` 开始要经过 9 台 DNS 服务器`）。每一层"经节点拨号、节点解析自己"都在同一个任务里
  一层层轮询下去，没有环也可能太深，撑爆线程的栈。
- 类型上也是递归的（发查询 → 经节点拨号 → 节点解析自己 → 发查询）：DNS 这边调用节点的地方装箱成 `dyn Future + Send`，
  切开递归，编译器才推得出 future 是 `Send`。
- 依赖图的顶点分 DNS 服务器和出站两种（tag 可以同名），边：

| 起点 | 边 |
|---|---|
| DNS 服务器 | `detour` 指向的出站 |
| 分组 | 所有直接成员（包括没选中的） |
| 有服务器的节点（socks、trojan、hysteria2、WireGuard） | `server` 是域名时解析它的 DNS 服务器：`server-resolver`，没写时按分流表选出的那台 |
| 套 TLS 的节点（socks、trojan），ECH 要查 DNS | `tls.ech.resolver`，没写时用写出来的 `server-resolver`，都没写时按分流表选出的那台。节点地址是 IP 时这条边也在 |

  direct 节点没有边：经过它发 DNS 查询时，目标就是上游的 IP，不用解析。
- 按分流表选的那两种边，查询是（节点域名或 ECH 查询名，`purpose=node`，`outbound=节点`，没有入站，没有 qtype）。
  分流表加载后不变，所以在建节点时就选好，存成固定的服务器，和显式写 tag 一样参与检查；运行时不再选。
  直连出站的 `resolve.server: policy` 不一样，它按每次拨号的目标域名选，但 direct 本来就没有边。
- 规则里的 `outbound` / `inbound` 写错（比如 `outbound` 写成分组，永远不命中）先报，再检查环：否则节点落到 `dns.final`，
  先看到的是一个由它引出的环。
- 有环时报出整条路径：

```text
DNS 拨号依赖成环：DNS `remote` -detour-> 分组 `proxy` -成员-> 节点 `hk` -server-resolver-> DNS `remote`
DNS 拨号依赖成环：DNS `remote` -detour-> `proxy` -成员-> `hk` -解析 hk.example（dns.final）-> DNS `remote`
```

  第二种是节点没写 `server-resolver`、分流表落到了走代理的 `final`。常见的修法是在前面加一条
  `{ match: { purpose: node }, server: local }`，让节点都问一台直连的 DNS。不自动挑一台直连的：
  那样会把节点域名发给用户没选的服务器，有多台直连 DNS 时也没有唯一答案。

## 4. 名额和顺序（不自锁）

经代理拨号时，节点可能要先解析自己的域名、查 ECH（子查询）。如果父查询拿着全局的 `dns-inflight` 名额去拨号，
`dns-inflight: 1` 时子查询永远等不到名额。所以**拨号（准备路径）时不拿全局名额**：

1. 查缓存、合并（不变）。
2. 等这台上游的连接名额（每台 4 个，见 dns-transport.md 4.2）。经代理的 `udp://` 也用这 4 个名额限制同时建立的通道。
3. 选节点；从池里借**经过同一个节点**的空闲连接，没有就拨号（经代理：`Node::connect` / `connect_packet`，可以发子查询）。
   这时不拿全局名额。子查询只会去依赖图里更靠后的服务器（没有环），不会等自己。
4. 路径准备好了才拿全局名额，构造报文（转发的客户端查询；内核自己的查询事先编码好）、收发、检查、还连接。
5. 借来的旧连接坏了要重拨、`udp://` 收到截断要用 TCP 重查时，**先放掉全局名额**，用同一个节点、同一个连接名额重新拨号。
   不重新选节点，也不再借另一条旧连接。触发条件和以前一样：旧连接只在标准查询、还没收到应答的任何字节时重拨，**只重拨一次**；
   截断后的 TCP 重查只给内核自己的查询（A、AAAA、ECH），UDP 来的客户端收到截断由它自己换 TCP，TCP 来的客户端一开始就用 TCP。

代价：`dns-inflight` 只限制"已经准备好路径、正在收发"的查询；正在经代理建连的，由每台上游 4 个连接名额限制。
直连的连接（`tcp://` 等）也按这个顺序。直连 `udp://` 的 UDP 查询例外：拿到全局名额后才开 socket（不然排队的每个都占一个 socket；
它也不用解析，不会有子查询），截断后的 TCP 重查也在同一个名额里。整个查询还是一个 5 秒总时限。

## 5. 各种传输经过节点

拨号目标总是配置的上游 `IP:端口`，`Dial { dst: Ip(上游), inbound: None, resolved: None }`，和健康检查一样。

| 上游 | 做法 |
|---|---|
| `tcp://` | `Node::connect` 拿到流，用 2 字节长度分帧 |
| `tls://` | 在这个流上做 **DNS 服务器自己的** TLS（`tls.server-name`、`trusted-certificate` 或指纹、ALPN `dot`）。经 trojan 时外层验代理、内层验 DNS 服务器 |
| `https://` | 同上，再走 HTTP/1.1 |
| `udp://` | **每次交换独占一个报文通道**（`connect_packet`），两次发送共用它。回包的来源要是上游的 IP 和端口，再做原来的 ID、问题、ECS 检查。截断后用同一个节点建 TCP 重查 |

- 独占通道省掉了 ID 冲突、签过名的查询不能改 ID、取消后迟到的回包串到别的查询上这些问题。代价：socks 每次要建控制连接、
  UDP ASSOCIATE；trojan 每次要 TCP + TLS（+ ws）。常用的是 DoH / DoT 走代理（连接复用），UDP 走代理先求对，真机测过再考虑共享通道。
- 关了 UDP 的 trojan 节点：`Node::connect_packet` 本身就拒绝（现在只有 `packet_targets` 拒绝），这次查询失败、带上节点名。
  TCP 来的客户端查询问 `udp://` 上游本来就用 TCP，不受影响。
- 通道发包用 `limits.udp-buffer` 的预算（和 UDP 映射共用，预算不够记一次 `udp_buffer_rejects`）。预算不够时这次查询**马上失败**，
  不等到超时（UDP 来的查询自己就占着一份预算，大查询可能永远申请不到第二份，空等还占着查询名额）。
- 给客户端的查询加 ECS 时，经过代理的 UDP 要给代理协议的包头留出地方：每层最多 28 字节，节点最多再经过 8 个 detour
  （docs/design/layers.md），按 9 层留 252 字节；单个包放得最少的是 vless（8192 字节），所以总长不能超过 8192 - 252。决定加不加时还没选节点，所以只要写了 detour 就留
  （包括 `detour: direct`、分组选中 direct）：加上 ECS 后在 7941～65507 字节之间的查询，经 detour 时不加 ECS，不写 detour 时加。
  只影响极大的查询，不再细分。
- 重发时申请不到预算：之前发出去过的就不重发，接着等那次的应答；一次都没发出去才马上失败。

## 6. 连接池

- 还是每台上游一个池：最多 4 条在用（建立中、收发中，占连接名额），另外最多 2 条空闲（不占名额），空闲 30 秒关。
  （dns-transport.md 里写的"一共 4 条"不准确，上一版就是 4 + 2。）**空闲连接记着它经过的节点**（直连另算），只借给选中同一个节点的交换。
  分组从 A 切到 B：A 的空闲连接留到过期，切回 A 时还能用；它们不占名额，不会挡住 B。
- 换网：池的代次加一，清空空闲连接；还在准备路径（经代理拨号）、还在收发的交换马上放弃，让出名额。
  换网优先：已经换了网时，就算旧网上的应答同时到了也不用它。客户端的查询在换网后才回来的应答照样交给客户端（直连 UDP），
  但不记 real-ip 反查（不能盖掉新网上同一个 IP 的记录）：反查表有自己的网络代次，查询开始时取，写入时在同一把锁里核对。
  直连 `udp://` 的 UDP 查询照旧回答等它的人（结果不写缓存）。
- 停止实例时关掉所有池。

## 7. 不走路由，不占入站的名额

- 经过 detour 发的查询直接用选中的节点拨号，**不经过路由规则**（不然一条劫持 53 端口的规则就能把查询送回自己）。
- 不占 `tcp_connections`（那是入站连接的名额，`tcp-connections: 1` 时唯一的客户端会把回答自己要用的名额占掉），
  不占 `udp_mappings` / `udp_flows` / `udp_channels`。每台上游 4 个连接名额限制它。
- 日志带：DNS 服务器 tag、实际节点（`proxy/auto/hk` 的形式）、复用还是新建、失败在哪一步。

## 8. 测试

- 构建：不存在的 detour、fake-ip 写 detour、经过没选中的成员成环、两台 DNS 互相成环、IP 节点的动态 ECH 继承成环，都报完整路径；
  静态 ECH、direct 指回同一台 DNS、两跳都合法的能加载。只被 detour 引用的节点能用，停止后能释放（`Weak` 升级失败）。
- 自锁：`dns-inflight: 1`、冷缓存，detour 是一个 `server` 写域名的 socks 节点（`server-resolver` 指向另一台 DNS），在总时限内答对。
- 走对出口：两个 socks 测试服务端把同一个上游地址转到不同的假 DNS（回答不同的 IP），selector 切换后新查询拿到另一个答案；
  trojan 测试服务端核对 CONNECT、UDP 的目标是上游的 IP:端口。覆盖 tcp、DoT（两层 TLS、内层的 SNI）、DoH、udp。
- UDP：来源端口不对的包丢掉（内存里的报文通道）；预算不够马上失败；截断后用同一个节点 TCP 重查
  （A 收到 UDP 后、回答截断前切到 B，重查还是到 A，之后的新查询到 B）；关了 UDP 的节点报错。
- 深度：8 台可以，9 台报错。
- 没做：域名 trojan 节点 + 动态 ECH 在 `dns-inflight: 1` 下同时查地址和 HTTPS 记录（要整套 ECH 测试环境）；
  报文通道里帧已经排队时取消，预算、名额回到基线。
- 换网：卡在代理握手时换网，旧的交换马上结束（不是等到 5 秒），新查询马上能问。
- 一条劫持所有 53 端口的路由规则不影响经 detour 的查询。
