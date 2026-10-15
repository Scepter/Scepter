# 内核代码结构

[dns-design/](dns-design/) 讲的是"配置长什么样、行为是什么"，这篇讲"代码里怎么分工"。

第 1～4 节是现在的样子和要守住的约定；第 5 节是还没有对应功能、但方向已经定下的设计，等功能落地时照着做。

---

## 1. 一条连接怎么走

```
入站 socks          Tunnel                 Router            出站 / DNS
   │  握手，读出目标      │                       │                   │
   │── connect(meta) ──▶│── route(meta) ──────▶│                   │
   │                    │                       │─ 需要 IP 时 ─────▶ Dns::resolve（purpose=route）
   │                    │◀── Action ────────────│                   │
   │                    │   Forward(出站) ─────────────────────────▶ Outbound::connect ─▶ dial
   │                    │   HijackDns → 由 DNS 模块回答
   │◀── Peer ───────────│
   │  回复客户端成功       │
   │── serve(peer) ────▶│  转发，或者在这条连接上回答 DNS 查询（Dns::exchange，purpose=client）
```

分成 `connect` 和 `serve` 两步，是因为 socks5 要等连上目标之后才能回复成功。

---

## 2. 目录

```text
src/
├── lib.rs            对外只有 Config 和 Instance；内核边界写在模块注释里
├── main.rs           命令行外壳
├── instance.rs       生命周期：启动、等待、停止
├── config/
│   ├── mod.rs        YAML → 结构体，不做业务逻辑
│   └── build.rs      结构体 → 运行时对象：解析引用、交叉检查，得到 Tunnel
├── session.rs        Address、Metadata（只放数据）
├── domain.rs         域名匹配，路由和 DNS 分流表共用
├── route.rs          匹配规则 → Action（只判断，不执行）
├── tunnel.rs         执行 Action：连出站、转发、劫持 DNS
├── dial.rs           所有向外的 socket 都从这里建；Happy Eyeballs；通用流类型 Stream
├── protocol/         协议编解码，入站和出站共用（socks5）
├── inbound/          入站：监听、握手、交给 Tunnel
├── outbound/         出站：direct、socks
└── dns/              分流表、缓存、报文、上游（udp）
```

功能来了再加文件，不提前建空目录。以后大概会有：`inbound/tun.rs`、`inbound/dns.rs`、`outbound/group/`、`dns/` 下的 doh、fakeip、hosts、`platform.rs`（打开网卡、protect、系统 DNS，见 [platform.md](dns-design/platform.md)）、`provider/`。

---

## 3. 核心抽象

| 抽象 | 职责 | 不做什么 |
|---|---|---|
| `Instance` | 持有入站任务；启动时一次性检查配置和端口 | 不初始化日志、不读文件、不建运行时 |
| `config::build` | 把 tag 引用变成对象（路由规则直接拿着 `Arc<Outbound>`），检查引用是否存在 | 运行时不再按字符串查找 |
| `Metadata` | 一条连接的数据：入站、来源、目标、路由时的解析结果 | 不调 DNS、不做判断 |
| `Router` | 按顺序匹配，返回 `Action`（`Forward(出站)` 或 `HijackDns`）；需要 IP 时惰性解析 | 不连接、不转发 |
| `Tunnel` | 执行 Action；限时；转发；以后的连接统计也放这里 | 不解析协议 |
| `Outbound` | enum；`connect` 返回通用的 `Stream` | 不自己建 socket，走 `dial` |
| `dial` | 建 TCP/UDP socket、Happy Eyeballs；以后 protect、绑定网卡、detour 都接在这里 | 不决定该连哪个 IP（那是出站的 `resolve` 设置） |
| `Dns` | 两层：`exchange` 回答客户端（完整报文）；`resolve` / `lookup` 给内核要 IP（带来源服务器）。两层共用分流表，都经过 `Server::exchange` 收发 | 客户端查询暂不走缓存（见第 6 节） |

---

## 4. 约定

1. **所有向外的 socket 都经过 `dial`。** 出站、代理节点、DNS 上游都一样。以后 Android 的 protect 只需要接在这一处。
2. **出站返回 `Stream`，不返回 `TcpStream`。** 协议握手写成"在任意流上进行"（见 `outbound/socks.rs` 的 `handshake`），以后 TLS、detour 才能叠上去。
3. **引用在 `build` 里解析一次。** 新增引用（分组成员、detour、DNS 的 detour）都在这里变成对象，也在这里检查成环。启动和热更新走同一条路径。
4. **路由只判断，Tunnel 执行。** 新的动作（`reject`、`resolve` 等）是加一个 `Action` 分支，加上 Tunnel 里的执行。
5. **`Metadata` 只放数据。** 新字段先想清楚它是不是连接本身的信息；执行过程中的状态（比如"是否已尝试解析"）放在执行的那一方（`route.rs` 的 `Context`）。

---

## 5. 以后的设计

这些功能现在还没有，这里先写下边界，落地时照着做，不提前写代码。

### 5.1 UDP

| 问题 | 设计 |
|---|---|
| 出站接口 | 和 TCP 分开：出站再加一个"建立报文通道"的方法，返回的通道要保留报文边界，每个包都带对方地址。不能装成 `Stream` |
| 路由的单位 | **flow**：同一个来源发往同一个目标的一串包。一次 socks5 UDP ASSOCIATE 里可以有很多目标，每个目标单独路由、单独选出站 |
| flow 内 | 第一个包决定出站，之后固定不变（分组也固定选中的那个节点）；回包按 flow 送回原来的客户端地址 |
| flow 生命周期 | 空闲超时后回收；flow 表要有上限（[platform.md](dns-design/platform.md)：增长的结构都要有上限） |
| 劫持 | `HijackDns` 对 UDP 就是"这个 flow 的每个包都交给 `Dns::exchange`" |
| TUN | TUN 收到的是原始 IP 包，由协议栈先变成 TCP 流和 UDP flow，再进入上面的流程。原始包不进入 Tunnel |

### 5.2 分组

| 问题 | 设计 |
|---|---|
| 是什么 | `Outbound` 的一个分支，对外和普通出站一样 |
| `members` | 在 `build` 时展开成有序的成员列表（`Arc<Outbound>`），运行时只做"从列表里选一个" |
| 选中状态 | 按 id（`provider/tag`）记录，不按对象，这样刷新后还能对上 |
| DNS 的 `outbound` 条件 | 指**真正拨号的那个节点**，不是分组 |
| 成环 | 分组点名分组可能成环，在 `build` 里检查 |

### 5.3 detour

| 问题 | 设计 |
|---|---|
| 放在哪 | `dial` 多一种"下一跳"：不是自己建 socket，而是让另一个出站去连 |
| 和路由的关系 | detour **直接调用指定的出站**，不再走一遍路由（mihomo 的 DNS 可以绕回流量路由，不学） |
| DNS 的 detour | DNS 上游通过注入的拨号能力发查询，DNS 模块本身不依赖出站列表 |
| 内部拨号 | DNS detour、健康检查这类拨号没有客户端连接，所以出站的参数要从 `&Metadata` 改成"目标地址 + 解析需要的信息"（入站变成可选） |
| 成环 | 节点解析（`server-resolve`）、DNS detour、出站 detour、分组成员合成一张依赖图，在 `build` 里统一检查，代替现在"server-resolve 必须直连"的简化规定（README 4.6） |

DNS 和出站互相依赖（解析节点要 DNS，DNS 走 detour 要出站），排不成严格的上下层；靠这张图保证不成环。

### 5.4 provider 与热更新

| 阶段 | 设计 |
|---|---|
| 构建 | 新配置（手写 + 各 provider 的片段）在旁边完整跑一遍 `build`，得到新的 `Tunnel`。失败就丢掉，继续用旧的 |
| 发布 | `Instance` 持有"当前的 `Arc<Tunnel>`"，原子替换 |
| 使用 | 一条连接开始时取一次，从路由到连接结束都用同一份；旧连接继续用旧的，直到结束 |
| 跨版本的状态 | 放在 `Tunnel` 外面，不随替换丢失：fake-ip 映射表、DNS 缓存、分组的选中项（按 id）。地址或密码变了的节点，健康状态要重新测 |
| 入站 | 第一版不随 provider 变化（[providers.md](dns-design/providers.md) 第 3 节） |

DNS 缓存现在用服务器的 tag 做 key。热更新后同一个 tag 可能换了地址，所以那时要改成用服务器的实际身份（地址 + detour）做 key。

---

## 6. 已知的简化

| 现状 | 以后 |
|---|---|
| 客户端查询（`Dns::exchange`）不走缓存，每次都转发 | 缓存改成存完整报文，`exchange` 和 `resolve` 共用 |
| 上游 UDP 应答被截断（TC）时原样交给客户端；即使客户端是通过 TCP 问的，它也只拿到截断的结果 | 上游支持 TCP 后，截断时改用 TCP 重查 |
| 劫持的 TCP DNS 连接上一次只回答一个查询，按顺序来 | 需要时再并发 |
| `Outbound::connect` 拿的是 `&Metadata` | 做 detour 时改，见 5.3 |
