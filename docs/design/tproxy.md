# Linux 透明代理入站（tproxy）

相关文档：[tun.md](tun.md)　[platform.md](platform.md)　[reject.md](reject.md)

---

## 0. 是什么

Linux 上除了 TUN，还有一种常见的接管方式：防火墙（nftables）用内核的 TPROXY 把要代理的包交给本机的"透明" socket。
内核不改包头，socket 直接拿到客户端原来的目标。和 TUN 比：

| | TUN | tproxy |
|---|---|---|
| 包怎么到内核 | 路由到网卡，再交给系统协议栈 | 系统 TCP 栈直接 accept，UDP 直接 recvmsg |
| 用户态开销 | 每个包读写网卡 | 和普通代理一样，只有载荷 |
| 只接管某些网卡、来源 | 难（靠路由表） | 防火墙按网卡选 |
| 当网关、旁路由 | 要另配转发 | 直接在 PREROUTING 接住转发来的包 |
| ICMP、其他协议 | 能处理 | 不接管（照常转发或本机处理） |
| 平台 | 都有 | 只有 Linux，要 root |

tproxy 主要给 Linux 网关、旁路由、服务器用，和 TUN 并存，不是替代。

**不在内核里分流。** 另一种做法是把路由规则编译成 eBPF 挂在网卡上，直连流量不进用户态。Scepter 的规则要看域名、
嗅探结果、出站组的选择，搬不进内核；那种做法还要很新的内核和专门的工具链，内核和用户态两边都持有连接状态。这里只做
nftables TPROXY。

---

## 1. 配置

```yaml
inbounds:
  - tag: tp
    type: tproxy
    listen: "[::]:7893"       # TCP 和 UDP 同一个端口
```

**内核只打开监听，不加也不改防火墙规则、策略路由。** 接管哪些网卡、哪些目标，和系统上已有的防火墙、多 WAN、VPN 怎么共存，
只有用户自己知道；内核替用户改，就要一直盯着规则还在不在、和别人抢不抢标记和路由表。所以规则全由用户写，用户文档给一份能直接用的。
（早先有过 `auto-rules`，去掉了；写了这个字段会报错，不悄悄忽略。）

配置检查：只支持 Linux；托管模式下不支持；`listen` 要写端口。

---

## 2. 入站：socket 和原目标

### 2.1 监听

TCP 监听 socket 和 UDP socket 绑同一个地址，都设 `SO_REUSEADDR`、`IP_TRANSPARENT`（IPv6 的是 `IPV6_TRANSPARENT`），
`[::]` 时关掉 `IPV6_V6ONLY`（双栈，不看系统的 `bindv6only`）。UDP 另开 `IP_RECVORIGDSTADDR`、`IPV6_RECVORIGDSTADDR`
（双栈 socket 收 IPv4 包时报的是 IPv4 的那种，两种都开）。

监听 socket 都打上内核自己 socket 的标记（3.1 的 `$OWN`）。accept 出来的连接继承监听的标记，回给客户端的包（包括
SYN-ACK）在 OUTPUT 上被放过，也不会被策略路由送回 lo。不靠 conntrack：防火墙可能对这些包 notrack，系统开着
`tcp_fwmark_accept` 时，不打标记的监听会让连接继承 SYN 上的接管标记，回包直接被送回本机。

### 2.2 TCP

原目标就是 accept 到的连接的本地地址（TPROXY 不改包头）。双栈 socket 上 IPv4 的地址是 `::ffff:a.b.c.d`，来源和目标都还原成
IPv4。之后和 direct 入站一样交给 `relay_tcp`（路由、拒绝时零 linger）。

本地地址是本机地址、端口是监听端口的连接，是客户端直接连了监听端口（不是经 TPROXY 来的）：没有"原来的目标"，直接关掉。
不能按端口一刀切：远端服务也可能就用这个端口。

### 2.3 UDP

`recvmsg` 收包，从控制消息取原目标（`IP_ORIGDSTADDR` 是 `sockaddr_in`，`IPV6_ORIGDSTADDR` 是 `sockaddr_in6`，按字节解析，
端口是网络字节序，v4 映射地址还原）。下面这些包丢掉、计数（`udp_tproxy_invalid`），不猜目标：

- 包或者控制消息被截断（`MSG_TRUNC`、`MSG_CTRUNC`）、没有原目标控制消息：说明实现或者系统有问题，当成别的目标会掩盖它；
- 来源和原目标的 IP 种类对不上；
- 原目标是本机地址的监听端口（直接发到监听端口的）。

注意控制消息里的原目标是内核按包头填的，不经 TPROXY、直接发来的包也有，所以第三条要单独判断。

整个入站一个 `UdpSession`，按来源建映射，和 direct 入站一样。fake-ip、嗅探、规则拒绝、`hijack-dns` 都在 Tunnel 里。

### 2.4 UDP 回包：伪造源地址

客户端发给 `D`，回包的源地址必须是 `D`（`Reply::from`，fake-ip、override、`hijack-dns` 时 Tunnel 已经还原成客户端原来的目标），
否则客户端（connect 过的 UDP socket、QUIC）不认。做法：一个透明 UDP socket bind 到 `from`，`sendto(client)`。

- **不 connect。** 内核的 TPROXY 先按包的四元组找"已连接、绑定具体地址"的 UDP socket，找不到时再按规则里写的地址
  （3.2 的回环地址）找监听的。不连接的回包 socket 不会被第一步找到；第二步找的是回环地址，也找不到它。客户端之后发往 `D`
  的包照常进监听 socket。
- **按 `from` 缓存，所有客户端共用**（没连接，发给谁都行）。只有 UDP 收发循环用这个缓存，不加锁。空闲超时和 UDP 映射一样，
  空闲时也定期清理；每个入站的上限是进程能开的 fd 数的四分之一，最多 4096 个，满了关掉最久没用的。建 socket 时 fd 用完了
  （`EMFILE`、`ENFILE`）就关掉一半最久没用的（排一次序），再试一次。建不起来的源地址 1 秒内不再试，免得本机有程序
  独占 53 端口时每个回包都做一遍系统调用。
- **`from` 不能是本机地址**（按本机网卡地址的快照判断，快照 5 秒过期；读失败时留着上一份，一次都没读到时所有地址都按本机
  地址算）、回环、组播、广播、未指定、端口 0、IPv6 链路本地：丢包、计数。快照更新后，已经绑在（现在是）本机地址上的
  回包 socket 马上关掉。回包 socket 设了 `SO_REUSEADDR`（要和监听 socket、别的回包 socket 共存），绑在本机某个服务的地址端口上的话，
  会抢走发给那个服务的包。正常的规则不接管发往本机的流量，这种 `from` 只会来自异常的目标、全锥形 NAT 下额外的对端、
  上游代理给的地址。
- `from` 是域名（上游 socks5 回的）、和客户端 IP 种类不同：丢包，同 TUN。
- 回包 socket 也打 `$OWN`：全锥形 NAT 下从别的对端回来的包在 conntrack 里是新连接（original 方向），`ct direction reply`
  放不过它，要靠标记。
- 发送缓冲满、单个包发失败（之前的包引起的 ICMP 错误也会报在这次发送上）：只丢这一个包，不关 socket。
- bind 失败按原因提示：`EACCES` / `EPERM` 是绑低端口（53、443）的权限，`EADDRINUSE` 是本机有程序独占了这个端口。
- `ReplyKind::Unreachable`：普通 socket 回不了 ICMP，忽略（同 direct 入站）。

### 2.5 权限

| 操作 | 权限 |
|---|---|
| `IP_TRANSPARENT`、`SO_MARK` | `CAP_NET_ADMIN` |
| 回包 socket 绑原目标的端口（53、443 这些低端口） | `CAP_NET_BIND_SERVICE` |

用 root 运行，或者给这两个能力。缺权限时监听、回包的错误里说明要什么。

---

## 3. 防火墙和策略路由（用户写）

完整的规则在用户文档（`site/content/zh/config/inbounds/tproxy.mdx`），端到端测试用的是同一份。这里只写内核对它的约定和原因。

### 3.1 内核自己的 socket

`$OWN` = `0x2022`，和 TUN 的自动路由同一个标记，**写在用户的规则里，不能随便改**。

配了 tproxy 入站时创建 `platform::Network`，交给 `Dialer`：所有出站、DNS 上游、健康检查、WireGuard、规则集刷新的 socket 都打它。
监听、回包 socket 也打（第 2 节）。规则里 OUTPUT 和 PREROUTING 都要先放过这个标记，否则 Scepter 自己的连接会被接管回自己。
`Network` 同时监控有没有换网，换了关掉已有的连接和 UDP 映射（[network-change.md](network-change.md)）。

实例启动之前下载规则集（CLI 先下载缺的再启动）用的 socket 也打：规则一直在，不打标记的连接会被接管进还没有的监听，下载失败、实例启动不了。

### 3.2 规则的要点

`$TPROXY` 是用户自己选的接管标记，策略路由让带它的包查一张表，表里只有 `local default dev lo`，包才被当成发往本机。

- **tproxy 写回环地址，`listen` 用未指定地址。** 内核先按包的四元组找已建立的 socket，找不到时按 tproxy 写的地址和端口找监听的。
  不写地址的话按收包网卡的主地址找，网卡没有地址时退回包的目标地址，可能找到绑在那个地址上的回包 socket（2.4）。写死回环地址，
  通配的监听一定能接住，回包 socket 一定不会被找到。
- **放过回复方向**（`ct direction reply return`）：本机其他服务的回包（SSH、socks 入站）和普通转发连接的回程不该被接管，它们不打标记。
- **发往本机地址、广播、组播的不接管**（`fib daddr type`）。
- **本机流量**：OUTPUT 上只能打标记。`type route` 链改了标记后系统重新查路由，命中 `local default dev lo`，包从 lo 进 PREROUTING，
  再交给监听 socket。PREROUTING 上 lo 进来的只认带接管标记的。
- **fake-ip 地址池排在保留网段前面**：常用的 `fc00::/18` 在 `fc00::/7` 里面，按保留网段放过的话拿到假 IPv6 的连接永远不会被接管。
- **找不到监听时丢掉**（`counter drop`）：tproxy 没找到 socket 时这条规则后面的部分不执行，落到下一条。不丢的话，Scepter 没在运行时
  转发流量会绕过代理直接出去。要不要这样由用户选。
- **DNS**：53 端口的流量和别的一样被接管，用路由规则 `hijack-dns` 交给 DNS 模块。发往局域网、本机 DNS 的查询在保留网段里，不被接管。
- 不把包的标记同步进 conntrack 的标记（那样会把接管标记带到回包上）。`rp_filter` 用默认值就行；`src_valid_mark` 保持 0
  （反向路径检查带上接管标记会查到 lo）。

要求：上游内核 5.2 起（inet 表的 `type route` OUTPUT 链），nftables 0.9.1 起。

---

## 4. 代码

- `src/inbound/tproxy/`：`linux.rs` 是监听、TCP accept、UDP 收包和原目标、回包 socket 缓存；`orig.rs` 按字节解析控制消息（各个系统上都能测）。
- `src/build/tun.rs`：`check_tproxy`（第 1 节的检查）。
- `src/instance.rs`：有 tproxy 入站时创建 `Network`。
- `src/platform/linux.rs`：`$OWN` 标记（`SOCKET_MARK`）、启动前下载用的 `Marker`。

## 5. 测试

- 单元测试（任何系统）：控制消息解析（完整长度、地址族、v4 映射、scope）、配置检查。
- Linux 交叉编译、clippy：`cargo zigbuild --target x86_64-unknown-linux-musl`、`cargo-zigbuild clippy --target x86_64-unknown-linux-musl`。
- 端到端（`tests/linux/tproxy.sh`，要 root、iproute2、nftables、python3）：客户端、网关、远端三个网络命名空间（名字带这次运行的
  后缀），网关上跑 Scepter，规则由脚本加。
  - 没有规则时流量直接转发；启动、退出前后系统的防火墙、策略路由、路由完全不变；
  - 加上规则：双栈的 TCP、UDP 被接管（远端看到的对端是网关），UDP 回包的源地址是原目标，规则拒绝收到 RST，IPv4、IPv6 的 DNS 劫持，
    拿到假 IP 再连，直接连监听端口被关掉；本机流量也被接管；
  - 正常退出、被强杀后规则都还在，转发流量超时（不是被直接转发）；再启动就恢复；
  - 运行中撤掉、再加上规则马上生效；`listen: 0.0.0.0` 时 IPv4 照常。
