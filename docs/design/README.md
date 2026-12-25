# DNS 配置模型说明

配置文件：[config.yaml](config.yaml)　流程图：[diagrams.md](diagrams.md)　provider 与 id：[providers.md](providers.md)　规则集：[rule-set.md](rule-set.md)　TUN 接管方式：[tun.md](tun.md)　出站模式：[mode.md](mode.md)

这份文档从零开始解释：一个连接在什么时候需要 DNS、DNS 分成两套配置时会出什么问题、新配置是怎么解决的。先读第 1、2 节就能抓住要点，后面的内容是细节。

---

## 1. 一个连接在哪些时刻需要 DNS？

以"浏览器打开 `a.com`"为例，整个过程中**最多**有 4 个时刻可能要把域名解析成 IP：

```
浏览器                         代理软件                                  外部网络
  │                               │
  │ ① "a.com 的 IP 是多少？"        │
  │ ─────────────────────────────▶│  (DNS 入站)
  │ ◀───────────────────────────── │  返回一个 IP（真的或假的）
  │                               │
  │ 连接这个 IP                    │
  │ ─────────────────────────────▶│  路由：这个连接走哪个出站？
  │                               │    ├ 规则只看域名 → 不需要 DNS
  │                               │    └ 规则要看 IP（如 GEOIP）→ 需要解析   ← 时刻 ②
  │                               │
  │                               │  出站：
  │                               │    ├ 直连 direct → 要知道连哪个 IP        ← 时刻 ③
  │                               │    └ 代理 proxy  → 先要知道代理服务器的 IP  ← 时刻 ④
  │                               │                    目标域名交给远端解析（本地不解析）
```

| 时刻 | 是谁在问 | 在配置里怎么控制 |
|---|---|---|
| ① | 客户端程序 | 分流表，`purpose: client` |
| ② | 路由规则（需要 IP 才能判断） | 分流表，`purpose: route` |
| ③ | 直连出站（要知道连哪个 IP） | 分流表，`purpose: dial` |
| ④ | 代理出站（要知道代理服务器在哪） | 分流表，`purpose: node`；或者代理出站上的 `server-resolver` 直接指定 |

**不是每个时刻都会发生。** 比如在 fake-ip 模式下，① 返回的是假 IP，并没有真正解析；路由如果在遇到 IP 规则之前就命中了，② 也不会发生；走代理时，目标域名由远端解析，③ 也不会发生。

---

## 2. DNS 分成两套配置会出什么问题？

假设为 ①② 和 ③ 各准备一套 DNS 配置：

- ①② 用"路由 DNS"：一组默认服务器，加上按域名分流
- ③ 用"直连 DNS"：直连出站单独指定的服务器

### 问题 A：同一个域名被解析两次

如果直连出站在 TCP 拨号时传的是**域名**，② 已经解析出来的 IP 就会被丢掉，③ 一定会再解析一次。

如果两次用的是同一个 DNS 服务器，第二次通常能命中缓存，问题不大；如果用的是两个不同的服务器，就会真的发出两次查询。

### 问题 B（更严重）：判断时用的 IP 和实际连接的 IP 不一样

```
② 路由解析 a.com（用路由 DNS）  → 得到 1.1.1.1 → 命中 GEOIP,CN 规则 → 走直连
③ 直连再解析 a.com（用直连 DNS）→ 得到 2.2.2.2 → 实际连的是 2.2.2.2
```

规则是基于 `1.1.1.1` 做出的判断，实际连接的却是 `2.2.2.2`。这次判断本身就不成立了。

### 根本原因

两套配置互相不知道对方的存在，而解析结果也没有记录"它是由哪个服务器解析出来的"。

---

## 3. 新设计的三个核心想法

### 想法一：只保留一张分流表

所有 DNS 服务器都写在 `dns.servers` 里，"哪个域名该问哪个服务器"只在 `dns.rules` 里写**一次**。不再存在两套可能互相冲突的配置。

（时刻 ④ 可以在节点上用 `server-resolver` 直接指定，不写时同样查这张表，见 4.6 节。）

### 想法二：每次解析都带上"是谁在问"

也就是第 1 节表格中的 `purpose`。这样分流表就能区分不同场景，例如：

```yaml
- match: { purpose: dial, outbound: direct }   # 直连出站在拨号时问
  server: local
```

大多数情况下根本不需要按 `purpose` 区分，只写域名规则即可；只有确实需要区分场景时才用到它。

### 想法三：解析结果附带"出自哪个服务器"

每个连接都会记录：

```
ip          = 1.1.1.1
resolved_by = remote      ← 这个 IP 是问 remote 得到的
```

到了直连出站时，它先算出"我这次应该问哪个服务器"：

- 如果和 `resolved_by` 是**同一个** → 直接使用这个 IP，不再重新解析
- 如果**不同** → 重新解析（这是你在配置里明确要求的，而不是意外发生的）

这就是配置中的 `reuse: same-upstream`。

---

## 4. 配置逐段解释

### 4.1 `dns.servers` —— 有哪些 DNS 服务器

```yaml
- tag: local
  address: udp://223.5.5.5
  detour: direct
```

- `tag`：服务器的名字，供其他地方引用
- `address`：服务器地址。已实现 `udp://`、`tcp://`、`tls://`（DoT）、`https://`（DoH），加密的可以写 `tls.server-name`、`tls.trusted-certificate`、证书指纹（tls.md 第 6 节）；
  `client-subnet` 给查询带上 ECS。见 [dns-transport.md](dns-transport.md)
- `detour`：**这条 DNS 查询本身**从哪个出站（节点或分组）发出。国外 DoH 一般走 `proxy`，否则可能被干扰。见 [dns-detour.md](dns-detour.md)

这里只是列出可用的服务器，并不决定由谁来用。

**fake-ip 也是一种 server（已实现）：**

```yaml
- tag: fake
  type: fake-ip
  inet4-range: 198.18.0.0/15   # 至少写一个
  inet6-range: fc00::/18
```

它不真正解析，而是从地址池里挑一个假 IP 返回，并记下 `198.18.0.5 ↔ a.com`。客户端连接 `198.18.0.5` 时，代理软件就知道它其实想访问 `a.com`。

- 地址池和映射表**全局只有一份**（最多一个 fake-ip 服务器）。连接不管从哪个入站进来，只要目标落在地址池里就去反查（`Tunnel::route`，在路由之前）。反查到域名后，连接的目标就换成这个域名，和客户端直接给出域名一样处理；落在池里却查不到映射（已经回收、内核重启过）时拒绝连接，不能猜。
- **fake 只回答 `purpose=client` 的查询。** 路由和直连拨号要的是真实 IP，如果拿到假 IP 就全乱了。所以指向 fake 的规则必须显式写上 `purpose: client`（只写它一个），漏写时加载配置报错；`route` / `dial` 的查询自然不会命中它。`dns.final`、直连出站的 `resolve.server`、节点的 `server-resolver` 也不能是 fake。没有"自动跳过"这条隐式规则，"命中第一条就停止"始终成立。
- **指向 fake 的规则还必须写 `qtype`**，只能是 `A`、`AAAA`、`HTTPS`、`SVCB`（见第 7 节第 5、9 条）。A / AAAA 拿假 IP（这种地址族没配地址池时回答空结果）；HTTPS / SVCB 回答空结果：它们的 `ipv4hint` / `ipv6hint` 带着真实 IP，转发给上游的话应用可能直接连真实 IP，绕过假 IP。代价是这类记录带来的 ECH 配置和首次连接就用 HTTP/3 的提示没有了。有 fake 规则、却没有一条覆盖 HTTPS 或 SVCB 时，加载配置给出警告。
- 应答的 TTL 是 30 秒。映射表的回收、上限见第 7 节第 8 条。

> 注意：`remote` 的地址写的是 IP（`1.1.1.1`）。如果写成域名（如 `dns.google`），还得先解析这个域名，又会遇到 4.6 节"代理节点域名"那样的先有鸡还是先有蛋的问题。草稿暂时要求 DNS 服务器地址写成 IP。

### 4.2 `dns.cache` —— 缓存

缓存的 key 是 `(服务器, 域名, 记录类型)`。同一个域名问同一个服务器，只要缓存还有效（TTL 没过期、没被淘汰），第二次就直接命中缓存，所以"同一个服务器被问两次"通常不会产生额外的网络请求。

例外：TTL 为 0 的结果不缓存；第一次查询还没回来时又来了第二次：内核自己的解析合并成一个上游查询（第 7 节 `dns/flight.rs` 那一条），客户端查询各发一次（[architecture.md](../architecture.md) 第 7 节）。

最多缓存多少条不在这里写，和其他资源上限一起放在 `limits.dns-cache`（见 4.7）。

### 4.3 `dns.rules` —— 分流表（核心）

```yaml
rules:
  - match: { rule-set: geosite:private }  # 局域网域名 → local
    server: local
  - match: { inbound: tun-in, purpose: client, qtype: [A, AAAA, HTTPS, SVCB] }   # tun-in 的客户端查询 → 假 IP
    server: fake
  - match: { rule-set: geosite:cn }          # 国内域名 → local
    server: local
  - match: { rule-set: geosite:geolocation-!cn }  # 国外域名 → remote
    server: remote
  - match: { purpose: dial, outbound: direct } # 直连拨号的其他域名 → local
    server: local
final: remote                                  # 兜底
```

从上往下匹配，**命中第一条就停止**。规则的顺序就是优先级（第 6 节会用到这一点）。

域名条件和路由规则一样有 `domain`、`domain-keyword`、`domain-wildcard`、`domain-regex` 四个字段，之间是"或"，见 [domain-match.md](domain-match.md)。也可以用 `rule-set` 引用规则集，只看其中的域名条目（[rule-set.md](rule-set.md) 4.2）。

- 第 1 条放在 fake 前面，局域网域名就不会拿到假 IP。不需要单独的"不发假 IP"名单，只是规则顺序。
- 第 2 条决定**哪些查询用假 IP**。上面的写法只对 `tun-in` 生效，从 `lan-dns` 进来的查询不命中，往下拿真实 IP。想对所有入站都用假 IP，去掉 `inbound` 即可。
- 第 2 条必须写 `purpose: client`（见 4.1），所以 `route` / `dial` 时不会命中它。

### 4.4 `inbounds` —— 查询怎么进来

**入站只负责把查询送进来，怎么回答全部由分流表决定。** 入站上没有 `mode`，也没有 fake-ip 设置。

```yaml
inbounds:
  - tag: lan-dns          # 给局域网设备用的 DNS 端口：direct 入站 + hijack-dns 规则（见下）
    type: direct
    listen: 0.0.0.0:53
  - tag: tun-in
    type: tun
    system-dns: true      # 把系统 DNS 设成 TUN 网段里的地址
  - tag: socks-in
    type: socks
    listen: 127.0.0.1:1080
```

DNS 查询进入 DNS 模块有三种方式：

| 入口 | 处理 |
|---|---|
| 发给 `direct` 入站（比如上面的 `lan-dns`） | 由路由规则 `match: { inbound: lan-dns }` + `hijack-dns` 交给 DNS 模块 |
| 发给 TUN 自己的 DNS 地址（`system-dns`） | 必然是 DNS，直接交给 DNS 模块 |
| 混在其他流量里、发往别处 53 端口的包（写死 `8.8.8.8` 的应用、socks5 UDP 里的 DNS） | 由路由规则决定要不要劫持（4.5 节的 `hijack-dns`） |

没有专门的 `dns` 入站：`direct` 入站只是一个不握手的端口，收到的 TCP、UDP 原样交给路由，目标是监听地址本身，由规则决定拿它做什么（当 DNS 服务器，或者用 `override` 改写目标做端口转发）。代价是要多写一条规则；忘了写时目标就是它自己，交给直连会被拒绝，不会连回自己形成环路（[mode.md](mode.md) 第 7 节）。

所谓 fake-ip 模式 / real-ip 模式，现在只是分流表的结果：查询命中了指向 `fake` 的规则，就是 fake-ip；否则就是 real-ip，真解析（`purpose = client`），应答原样交给客户端。不同入站想要不同行为，用 `inbound` 条件区分即可（见 4.3）。

**real-ip 反查（`dns.reverse-mapping: true`，默认关）。** 记下客户端查询拿到的真实 IP 是哪个域名的（从问的域名沿 CNAME 链走到的 A / AAAA 记录，有效期是链上最小的 TTL，最长 1 小时；TTL 为 0、截断、出错的应答不记）。之后连接的目标是这个 IP 时，路由的域名规则用这个域名匹配。它**只是提示**（[tun.md](tun.md) 4.2 第 4 条）：连接进来时只带着 IP，证明不了它对应的是哪一次查询，所以连接的目标还是这个 IP，direct 和代理都连这个 IP，`resolved_by` 也不记。同一个 IP 被多个域名用到时（CDN），后写的覆盖先写的：连接通常紧跟着最近的一次查询；代价是共用 IP 的两个域名分流不同时，可能按另一个域名选了出站。上限 `limits.reverse-mapping`。

上游给客户端的真实应答里有落在 fake-ip 地址池里的地址时，回答 SERVFAIL：客户端连这个地址时会被当成映射表里别的域名。

**为什么不把 fake-ip 放在入站上？** 入站一多就会出问题：局域网设备通过 `lan-dns` 拿到假 IP，随后的连接却可能从 tproxy 入站进来，反查必须查同一张表。地址池和映射表本来就是全局的，挂在某个入站下面在概念上是错的。

**socks5 / http 入站不需要劫持。** 应用直接把域名交给我们（socks5h、HTTP CONNECT）。如果应用先在本地解析，它的查询走的是系统 DNS，根本不经过我们。

TUN 地址与 fake-ip 地址池的关系、TUN 接管哪些 IP，见 [tun.md](tun.md)。

### 4.5 `route` —— 路由

```yaml
rules:
  - match: { port: 53 }                     # 发往别处 53 端口的流量
    action: { type: hijack-dns }            # 交给 DNS 模块
  - match: { rule-set: geosite:cn }       # 只看域名
    action: { type: route, outbound: direct }
  - match: { rule-set: geosite:geolocation-!cn }
    action: { type: route, outbound: proxy }
  - match: { rule-set: my-mixed-list }      # 混合：既有域名又有 IP
    action: { type: route, outbound: proxy }
  - match: { rule-set: geoip:private, no-resolve: true }   # 看 IP，但不主动解析
    action: { type: route, outbound: direct }
  - match: { rule-set: geoip:cn }             # 看 IP
    action: { type: route, outbound: direct }
final: proxy
```

`rule-set` 引用顶层 `rule-sets` 里声明的名单（`geosite:cn` 这类名字也只是 tag，要声明），写法、格式和匹配语义见 [rule-set.md](rule-set.md)。上面的 `no-resolve` 还没有实现。

每条规则是 `match` 加一个 `action`，`action` 的 `type` 决定这条规则做什么、能写哪些字段：

| `type` | 字段 | 命中后 |
|---|---|---|
| `route` | `outbound`（节点、端点或分组），可选 `override` | 交给出站，结束 |
| `hijack-dns` | 无 | 当作 DNS 查询交给 DNS 模块，结束 |
| `reject` | 可选 `method`（[reject.md](reject.md)） | 拒绝，结束 |
| `override` | `target: host:port` | 改写目标，继续往下匹配 |
| `sniff` | `protocol`，可选 `timeout`、`skip-domain`（[sniff.md](sniff.md)） | 嗅出域名，继续往下匹配 |

`hijack-dns` 对所有入站都生效。某个入站不想被劫持，就在 `match` 里加上 `inbound` 条件。劫持写在路由规则上，而不是写在 TUN 上，所以不只对 TUN 生效。

`route`、`hijack-dns`、`reject` 是**终点**，命中就结束；`override`、`sniff` 只**修改连接**，然后继续往下匹配。`override`：把目标改成这个地址，用来做端口转发、反向代理（配合 `direct` 入站）。后面的规则看到的是新目标，路由时为原目标解析出的 IP 随之作废。`route` 也可以带 `override`，意思是条件按原目标判断，命中后改写目标直接交给这个出站，不再匹配后面的规则。

```yaml
inbounds:
  - { tag: web-in, type: direct, listen: 0.0.0.0:8080 }
route:
  rules:
    - match: { inbound: web-in }
      action: { type: override, target: 10.0.0.5:80 }    # 改目标，继续匹配
    - match: { ip-cidr: 10.0.0.0/8 }
      action: { type: route, outbound: direct }         # 看到的是 10.0.0.5:80
```

终点还是修改由 `type` 一处决定，每种 `type` 只能写自己的字段，没有意义的组合（改写再劫持、拒绝时带出站）写不出来。为什么这样分见 [architecture.md](../architecture.md) 6.5。

规则**从上往下按顺序匹配**。解析时机是**用到时再解析**：

1. 遇到第一条需要 IP 的规则时，才去解析（`purpose = route`），结果记在连接上，后面的规则直接使用。
2. 混合规则集：先比对其中的域名条目；没命中，且集合里有 IP 条目时，才触发解析。
3. 如果在第一条 IP 规则之前就已经命中，就不会解析。

**对普通规则（不带 `no-resolve`）来说，匹配结果与"一开始就解析"完全相同**，所以不存在顺序上的陷阱。只是对那些靠域名规则就能决定的连接，省掉了一次解析。（带 `no-resolve` 的规则是例外，见下文。）之所以不在一开始就解析，是因为那样会：

- 让 fake-ip 失去意义（本地每个域名都要查一遍）
- 让每个连接都等待 DNS，DNS 一慢就全部变慢
- 把本该走代理的域名也发给某个 DNS，造成泄露

一个域名解析出多个 IP 时，IP 规则**只要有一个 IP 命中就算命中**。规则判断的是"这个域名该走哪个出站"，而不是"该连哪个 IP"：命中后，出站拿到的是全部 IP，由它们竞速（见 4.6）。这样规则仍然严格按顺序生效，也不用为不同的 IP 分别走规则、重复发起连接。

**`no-resolve: true`**（写在 `match` 里）：这条规则只用**匹配到这一条时**连接上已有的 IP（比如客户端直接访问 IP、real-ip 模式下已经带着 IP、或者前面的规则已经触发过解析），不会为它专门发起解析。

所以带 `no-resolve` 的规则，结果取决于前面有没有规则触发过解析，和"一开始就解析"**不等价**。例如：

```yaml
- match: { rule-set: geoip:cn, no-resolve: true }   # 第 1 条
  action: { type: route, outbound: direct }
- match: { domain: [a.com] }      # 第 2 条
  action: { type: route, outbound: proxy }
```

连接 `a.com` 时，惰性解析下第 1 条没有 IP 可用、直接跳过，命中第 2 条走 proxy；如果一开始就解析，而 `a.com` 恰好是国内 IP，第 1 条就会命中走 direct。这正是 `no-resolve` 想要的效果（"不要为我解析"），但要知道它会受前面规则的影响。

想知道某个连接"到底有没有解析、在哪里解析、问的是谁"，可以在日志或面板上展示，例如："在第 5 条规则处解析，使用 remote"。

### 4.6 `outbounds` —— 出站

**直连：**

```yaml
resolve:
  server: policy          # 按分流表查（purpose=dial, outbound=direct）
  reuse: same-upstream
```

| `reuse` 值 | 连接上已有 IP 时 | 适合的场景 |
|---|---|---|
| `same-upstream`（默认） | 是同一个服务器解析的就复用，否则重新解析 | 大多数情况 |
| `always` | 有 IP 就复用 | 要求路由判断和实际连接用同一份解析结果 |
| `never` | 总是重新解析 | 直连只认自己问到的结果 |

复用时，解析出的**全部** IP 一起竞速（Happy Eyeballs），包括没有命中规则的那些。复用保证的是"判断和连接用的是同一份解析结果"，不保证最终连上的就是命中规则的那个 IP（4.5 已经说明，规则决定的是出站）。`never` 仍然会用 DNS 缓存，只是不复用连接上记录的结果。

`server` 也可以直接写成某个服务器的 tag（例如 `local`），相当于给直连单独指定一台 DNS 服务器。

**代理：**

```yaml
server: a.example.com:443
server-resolver: local     # 节点自己的域名用哪个 DNS 解析，可以不写
```

目标域名原样交给远端解析。

代理节点（socks、trojan、vless）的 `tls`（socks 不写就是明文；trojan、vless 必须写，要写 `enabled`）、`transport`（WebSocket，或者 [gRPC](grpc.md)）、`detour`（经过别的出站连到节点，链式代理）
见 [layers.md](layers.md)；hysteria2 和 WireGuard 端点也能写 `detour`（外层 UDP 经它的报文通道发出，layers.md 第 8 节），trojan、vless 的字段见 [trojan.md](trojan.md)、[vless.md](vless.md)。经过 detour 时节点的域名仍按下面的方式在本机解析，交给下一跳的是 IP。

时刻 ④：代理节点经常写成域名，连接它之前得先查出它的 IP。写了 `server-resolver` 就问这台；没写时查分流表，
查询是（节点的域名，`purpose=node`，`outbound=节点的 tag`，没有入站）。trojan 动态 ECH 的 HTTPS 记录同理
（tls.md 第 3 节）。分流表加载后不变，所以建节点时就选好了，和直接写 tag 没有区别。

```yaml
- match: { outbound: [hk, jp] }     # 点名节点（写节点，不能写分组）；例外写在前面
  server: other
- match: { purpose: node }          # 其余代理节点（包括以后加的）都问 local
  server: local
# ……然后才是 geosite 这些宽的域名规则：命中第一条就停止，节点的域名也可能落进它们
```

单独有个 `node`，而不是并进 `dial`：常见的意图是"节点统一问直连的 DNS，直连访问的网站照常分流"，
并进 `dial` 就得把节点一个个列出来。只写域名的规则两种都会命中。

这一步最容易出的问题是**成环**。假如用 `remote`（`detour: proxy`）去查 `a.example.com`：

```
要连 proxy-a → 需要 a.example.com 的 IP
  → 问 remote，但 remote 的查询要通过 proxy-a 发出
    → 要连 proxy-a → 需要 a.example.com 的 IP → ……（死循环）
```

节点没写 `server-resolver`、分流表又落到走代理的 `final` 时就是这样。加载配置时把 DNS 服务器的 `detour`、分组成员（包括没选中的）、
节点解析自己要问的服务器合成一张图，有环就报出整条路径，指出是哪条规则选出的（[dns-detour.md](dns-detour.md) 第 3 节）。
不成环的都允许（依赖链最多经过 8 台 DNS 服务器），比如节点 B 的域名借一个地址是 IP 的节点 A 去解析。没有"必须直连"这种一刀切的规定，
也不自动挑一台直连的 DNS：那会把节点域名发给用户没选的服务器。

写了 `rule-set`、`ssid` 的规则对它不命中：节点用哪台服务器在加载配置时就定下来，这两样在运行中会变（[rule-set.md](rule-set.md) 7.3）。

节点的域名不另设一套 DNS 配置：不写 `server-resolver` 时用的是同一张分流表，靠 `purpose: node` 区分。

### 4.7 `limits` —— 资源上限

整个内核共用的上限，不写就用默认值，按项补（写了一部分时其余的仍用默认值）。默认值由宿主按平台选
（`scepter::Defaults`，见 [platform.md](platform.md)「宿主接口」）：桌面和 macOS 的 NE 用"默认值"一列；
iOS 的 Network Extension 只有约 50 MB 内存，用"受限环境"一列（`LimitsConfig::constrained`）。

| 配置项 | 默认值 | 受限环境 | 管什么 | 限制 |
|---|---|---|---|---|
| `udp-mappings` | 1024 | 512 | UDP 映射个数，每个客户端源地址一个。满了丢新来源的包，不挤掉旧映射 | 不能是 0 |
| `udp-flows` | 不限 | 2048 | 所有映射一共的 flow 数（一个来源发往一个目标是一个）。满了先清掉超时的 flow，还是满就丢发往新目标的包，不挤掉还在用的。每个映射另有 1024 个的上限 | 不能是 0 |
| `udp-timeout` | `5m` | `2m` | 映射和 flow 空闲多久后回收，只有客户端发出的包才续期 | 不少于 `2m`（RFC 4787 REQ-5） |
| `udp-buffer` | `8MiB` | `1MiB` | 排队中的 UDP 包总字节数，超出就丢。每个包最少按 256 字节算（包头空位、队列槽位也占内存，空包、小包不能不占预算）。QUIC 嗅探重组 ClientHello 收下的数据也算（[sniff.md](sniff.md) 第 5 节） | 不少于 `64KiB`，否则大包永远排不进去 |
| `dns-cache` | 4096 | 512 | DNS 缓存条数 | 不能是 0 |
| `dns-inflight` | 128 | 32 | 同时在等上游回答的 DNS 查询数，满了排队等。等待的人都走了的内核查询只用空着的名额：一有查询排队就放弃，不让在等的查询多等（[dns-transport.md](dns-transport.md) 4.3） | 不能是 0 |
| `tcp-connections` | 1024 | 192 | 同时处理的 TCP 连接数，满了新连接直接关闭 | 不能是 0 |
| `udp-channels` | 2048 | 768 | UDP 通道总数（一个映射经过几个节点就有几个），满了新 flow 丢包 | 不能是 0 |
| `probes` | 4 | 2 | 分组的健康检查同时进行几个 | 不能是 0 |
| `fake-ip` | 16384 | 4096 | fake-ip 映射条数（一个域名一条，A、AAAA 共用，一条两三百字节），满了回收最久没用的；还不超过地址池能发的地址数 | 不能是 0 |
| `reverse-mapping` | 4096 | 1024 | real-ip 反查记多少个 IP，满了挤掉最早的 | 不能是 0 |
| `quic-window` | `16MiB` | `4MiB` | 每条多路复用连接（hysteria2 的 QUIC、[grpc 传输层](grpc.md)的 HTTP/2）的接收窗口上限，单个流的接收窗口取四分之一。QUIC 的发送方向也以此为上限，实际随在途数据量调整。也是吞吐上限（窗口 / RTT），见 [hysteria2.md](hysteria2.md) 第 5 节 | 不少于 `256KiB` |
| `relay-buffer` | `64KiB` | `16KiB` | TCP 转发每个方向的缓冲上限。一开始不分配：先读进栈上 4 KiB 的小缓冲，读到的小消息直接写出去；读满了（或者写端要等）才分配 8 KiB，之后一次读满就翻倍到上限，一秒内没读到数据就整个还掉（再读满时直接回到长到过的大小）（`tunnel/relay.rs`）。只有正在大量传输、一次读得满的连接用到这么大，空闲的连接不占转发缓冲。桌面按 2.5 Gbit/s 的出口算（每 100 微秒约 31 KB），64 KiB 够用；更大的只在回环满速时省 CPU（直连 64/128/256 KiB 每 GB 0.18/0.15/0.13 秒），真实链路用不到。WireGuard 用户态 TCP 每条连接的收发缓冲最大是它的 16 倍（最多 4 MiB，[endpoint.md](endpoint.md) 第 5 节） | `8KiB` 到 `1MiB` |

时长写 `30s`、`5m`、`1h`，大小写 `KiB`、`MiB`、`GiB`；不带单位、单位写错、字段名写错都在加载时报错。

没有通道的 UDP 映射（通常只有劫持的 DNS 查询）在外面不占端口，空闲 10 秒就回收，不等 `udp-timeout`。
TUN 的 `system-dns` 查询根本不建映射（直接交给 DNS 模块）：系统每个 DNS 查询换一个源端口，改成这样之前，真机上每秒四十几个查询就能把 512 个映射占满。

名额满了被拒绝时，每种原因第一次立刻告警，之后至少隔 10 秒才汇总告警一次，不逐包记日志；累计次数在运行统计里（`Control::stats`）。

各项的单位成本和 iOS 真机实测见 [apple/bench/README.md](../../apple/bench/README.md)。

---

## 5. 完整流程示例

以下示例都使用 [config.yaml](config.yaml) 的默认配置。为了方便对照，分流表的 5 条规则简称为：

```
D1 局域网 → local    D2 tun-in → fake    D3 cn → local    D4 !cn → remote    D5 直连拨号 → local
```

### 例 1：从 tun-in 访问国内网站 `baidu.com`

```
① 客户端问 baidu.com（inbound=tun-in）
   → D1 没命中，D2 命中 → fake → 返回假 IP 198.18.0.5（没有真正解析）
② 路由：geosite:cn 命中 → direct（还没遇到 IP 规则，没有解析）
③ 直连拨号：resolved_by 为空 → 查分流表（purpose=dial, outbound=direct）
   → D2 不命中（purpose 不是 client）→ D3 命中 → local
   → 问 local，得到真实 IP，发起连接
```
**共解析 1 次。**

### 例 2：从 tun-in 访问国外网站 `google.com`

```
① D2 → 返回假 IP
② 路由：geolocation-!cn 命中 → proxy
④ 代理：用 local 解析 a.example.com（首次连接后走缓存）
   把 "google.com" 原样发给远端，由远端解析
```
**目标域名本地解析 0 次。**

### 例 3：从 tun-in 访问一个不在任何列表里的域名 `x.com`

```
① D2 → 返回假 IP
② 路由：
   域名规则都没命中
   混合规则集 my-mixed-list：域名条目没命中 → 需要比对 IP 条目 → 触发解析
     查分流表（purpose=route）→ D2 不命中（purpose 不是 client），其他都没命中 → final: remote
     得到 IP 5.5.5.5，记录 resolved_by=remote
     IP 条目也没命中
   geoip:private：用已有的 5.5.5.5 比对，没命中
   geoip:cn：用已有的 5.5.5.5 比对，命中 → direct
③ 直连拨号：查分流表（purpose=dial, outbound=direct）
   → D5 命中 → local
   local ≠ remote → 重新解析，得到 6.6.6.6
```
**共解析 2 次，并且判断用的 IP（5.5.5.5）和实际连接的 IP（6.6.6.6）不同。** 这正是第 2 节问题 B 的情况。区别在于，这里是配置明确要求的结果，并且可以修改：

- 想让判断和连接一致 → 直连设置 `reuse: always`
- 想让直连统一用国内 DNS，接受两次解析 → 保持现状

### 例 4：你最初提到的场景

> 域名 `a.com` 在 DNS 规则里配置为用 remote，但路由规则让它走直连

假设 `a.com` 属于 `geosite:geolocation-!cn`，同时用户在路由中加了一条 `a.com → direct`。

**局域网设备通过 `lan-dns` 查询（不命中 D2，即 real-ip）：**
```
① 客户端问 a.com（inbound=lan-dns）→ D2 不命中 → D4 → remote
   → 得到 IP 1.2.3.4；开了 reverse-mapping 时记下 1.2.3.4 → a.com（提示）
② 客户端连 1.2.3.4：路由用提示 a.com 匹配域名规则 → direct
③ 直连拨号：目标是 IP，直接连 1.2.3.4，不解析
```
**共解析 1 次，客户端拿到的 IP 就是实际连接的 IP。** 反查出的域名只是提示，所以 ③ 不会按 a.com 再解析一次（那样可能连到另一个 IP，见 tun.md 4.2 第 4 条）。

---

## 6. 常见需求怎么配

### "直连一律用国内 DNS，不管域名是什么"

把直连规则移到分流表**最前面**：

```yaml
rules:
  - match: { purpose: dial, outbound: direct }   # ← 移到第一条
    server: local
  - match: { rule-set: geosite:cn }
    server: local
  ...
```

或者直接在出站里指定：`resolve: { server: local }`。

代价是：例 4 会变成解析 2 次（remote 一次，local 一次）。

### "路由判断和实际连接必须用同一份解析结果"

```yaml
outbounds:
  - tag: direct
    resolve:
      reuse: always
```

### "直连总用自己的 DNS 重新解析"

```yaml
outbounds:
  - tag: direct
    resolve:
      server: local       # 直连固定问 local
      reuse: never
```

### "不想在本地解析任何目标域名"

使用 fake-ip，并且给所有 IP 规则加上 `no-resolve: true`（或者干脆不写 IP 规则）。走直连的连接仍然需要在拨号时解析一次，这是不可避免的。

---

## 7. 还没想清楚的问题

1. **`purpose` 是否值得保留？**（倾向保留）用户手写时，实际只用到 `dial + outbound` 这一种组合，也许可以简化成 `match: { outbound: direct }`（隐含"拨号时"）。但内核内部必须区分 `client` 和其他 purpose，因为 fake 只回答 `client`（4.1）。所以这个概念要保留，只是用户很少需要手写。
2. **`reuse` 的默认值应该是 `same-upstream` 还是 `always`？** `always` 最符合直觉，但直连有可能连到不是最优、甚至被污染的 IP。
3. **real-ip 模式下，回答客户端之前要不要先跑一遍路由，预测这个域名会走哪个出站？** 对纯域名规则可以预测准确，遇到 IP 规则就又会变成"先有鸡还是先有蛋"的问题。
4. **DNS 服务器地址允许写域名吗？** 允许的话，需要再加一个类似 `server-resolver` 的设置来解析它。
5. ~~fake 应答查询 A/AAAA 以外的类型怎么办？~~ 已定（4.1）：指向 fake 的规则必须写 `qtype`，只能是 A、AAAA、HTTPS、SVCB，漏写或写了别的类型时加载配置报错。`qtype` 条件只有客户端的查询才有，所以写了它就要写 `purpose: client`。
6. ~~路由规则的结果形式~~ 已定（4.5）：每条规则一个带 `type` 的 `action`，`route`（交给出站）也是一种动作。
7. **路由时解析失败怎么办？** 现在解析失败时，后面所有 IP 规则都按"没命中"处理，继续往下匹配。这可能改变结果：比如某条 IP 规则本该让连接走代理，`final` 是 direct，路由用的 DNS 刚好超时，这个连接就直连了。可选做法：

   | 做法 | 效果 |
   |---|---|
   | 按"没命中"继续（现状） | 连接不会因为 DNS 故障而失败，但结果可能和正常时不同 |
   | 整个连接失败 | 结果一定可靠，但 DNS 一出问题连接就都断了 |
   | 交给远端解析 | 只适用于最终走代理的连接 |

   至少要把选的做法写清楚，日志里也要能看出"这次是因为解析失败才没命中"。
8. ~~fake-ip 的地址怎么回收？~~ 已定（`src/dns/fakeip.rs`）：

   - 映射表有 N 个槽（`limits.fake-ip`，不超过地址池能发的地址数），一个域名一个，A、AAAA 共用。槽 i 在第 g 代的地址是 `首地址 + i + (g mod G) × N`，G 是地址池能放几轮 N 个地址。反查直接由地址算出槽和代数，不用第二张表。
   - 满了回收**最久没用**的槽（发出假 IP、连接反查命中、活跃的 UDP flow 续期都算用），代数加一，换一个新地址。还缓存着旧地址的应用连过来是 miss（拒绝），而不是连到别的域名上：旧地址要等这个槽再被回收 G - 1 次才会重新发出。G 小于 2 时加载配置给出警告。
   - 用过的地址在应答的 TTL（30 秒）内一定有效：保留期从最后一次用算起，最久没用的槽也在 30 秒内用过时不回收，这次查询回答 SERVFAIL。
   - 已建立的 TCP 连接在反查时就拿到了域名，之后和映射无关。UDP 的 flow 按假 IP 记、后面的包不再反查，所以 flow 记下槽的代数，每个包比对一次（原子读，不加锁），槽被回收了就重新路由；活跃的 flow 每 10 秒续一次期，映射不会在它还在用时被回收。
   - 和本机、链路本地、组播、IPv4 映射的 IPv6 等保留网段重叠的地址池，加载配置时报错。
   - **不持久化。** 每次启动随机选起始代数，重启前发出的地址多半对不上任何槽（拒绝）。G 越大越可靠；小地址池上重启后仍可能把旧地址发给别的域名。
   - 连到一个查不到映射的假 IP 时直接拒绝连接。
   - 映射表和普通 DNS 缓存分开管理，进程内一份。重载时地址段没变就接着用（[reload.md](reload.md)）。
9. ~~fake-ip 时，A/AAAA 以外的查询要和 TUN 接管范围一起设计。~~ 已定：HTTPS / SVCB 也交给 fake，回答空结果（4.1）。没有采用"去掉地址提示、保留其余参数"（这样能保留 ECH）：要完整地重新编码记录，处理 `mandatory`、压缩指针和别的段，复杂得多。
10. **"优先 IPv4 / 优先 IPv6 / 仅 IPv4 / 仅 IPv6"的设置（TODO）。** 拨号前的解析已经不会被一种不响应的记录拖住：

   | 解析时机 | 现在 |
   |---|---|
   | ③ 直连拨号、④ 解析节点域名（`Dns::lookup`） | A 和 AAAA 同时查，一种先查到 IP 后，另一种最多再等 50ms，就先交给 `dial::tcp_any` 开始连；没等到的那种接着查，查到了加进正在进行的竞速 |
   | ② 路由（`Dns::resolve`） | 只查走到的那条规则的网段里出现过的地址族：只有 IPv4 网段的规则只查 A，两种都有的同时查、都等回来（"有一个命中就算命中"，少一种可能选错出站）。后面的规则要另一种时再补查。一个 IP 不会命中另一种地址族的网段，所以和两种都查时的结果一样 |

   内核自己的解析（路由、拨号、解析节点域名）不要 AAAA 里的 IPv4 映射地址（`::ffff:a.b.c.d`），转发给客户端的应答原样不动：正常的 AAAA 不会有它，它能让一条 IPv6 记录把连接引到任意 IPv4 地址（比如内网，DNS 重绑定常用的写法）。IPv4 地址只认 A 记录，上面"只有 IPv4 网段只查 A"才严格成立。

   direct 复用路由的结果时，路由没查的那种交给拨号去补查（问路由时的那个服务器）：TCP 先连已有的地址，补查到的加进竞速（IPv4 先连上就不必等它）；UDP 最多再等 50ms，让发不出去时还有另一种地址可换。

   同时在查同一个（服务器、域名、记录类型）的查询合并成一个（`dns/flight.rs`）：很多连接同时访问同一个新域名时，上游只收到一个查询，大家等同一个结果。一个等待者取消不影响别人；所有人都走了，查询也照样查完、写进缓存，借来的连接还回池里：每个合并查询有一个推动它的任务（最多 `dns-inflight` 的 4 倍个，满了退回由等待者推动、所有人走了就取消；停止实例时取消）。没人等的查询只用空着的名额，有查询排队等名额（`dns-inflight`、连接名额）时马上放弃，不让在等的查询多等。拨号用不到没等到的那种时就把它丢掉，靠的就是这一点：否则它每次都被取消，永远进不了缓存，之后每次拨号都要再等它、再查一遍。

   这两项改动前后的实测对比见 [apple/bench/README.md](../../apple/bench/README.md)。

   剩下的是这个设置本身：加上时，"仅 IPv4 / 仅 IPv6"只查一种，"优先"改变 `tcp_any` 的排序。

   这个设置**写在请求上**（在路由之前就已确定，例如入站上，或者写成一个路由动作的参数），不写在出站上。这样路由时就知道它：选了"仅 IPv4"，路由那次也只查 A，IP 规则只拿 IPv4 去匹配。否则可能出现某个 IPv6 命中了规则、选出了出站，出站却只连 IPv4，实际连的地址没有被规则判断过。路由、出站拨号、复用路由结果，都用同一个设置。出站上以后如果也要"仅 IPv4"，只能在拨号时过滤已有地址，影响不到路由。
