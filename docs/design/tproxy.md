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
    auto-rules: true          # 自动加防火墙规则和策略路由，退出时撤销（默认 false：用户自己写）
    local: true               # 接管本机发出的流量（要 auto-rules；没写时接管）
    interfaces: [br-lan]      # 接管从这些网卡进来的转发流量（要 auto-rules；没写时不接管转发流量）
    route-exclude: [203.0.113.0/24]   # 额外不接管的目标网段（要 auto-rules）
```

| `local` | `interfaces` | 接管什么 |
|---|---|---|
| 没写 / true | 没写 | 只有本机发出的 |
| false | 写了 | 只有从这些网卡进来的转发流量（网关） |
| 没写 / true | 写了 | 两者 |
| false | 没写 | 配置报错：什么都不接管 |

默认只接管本机：它会改整台机器的防火墙，接管哪些网卡进来的流量要用户明确写出（WAN、Docker 的网桥、别的 VPN 网卡都可能有流量进来）。

配置检查：
- 只支持 Linux；托管模式下不支持。`listen` 要写端口。
- `local`、`interfaces`、`route-exclude` 只在开了 `auto-rules` 时能写。
- 开了 `auto-rules` 时 `listen` 要是 `0.0.0.0`（只接管 IPv4）或 `[::]`（IPv4 和 IPv6），原因见 3.2。
- 网卡名最多 15 个字符，只能有字母、数字和 `-_.:@`，不能是 `.`、`..`（原样写进规则脚本）；不能写 `lo`，不能重复。还不存在的网卡可以写（网桥、VPN 可能后起来）。
- 最多一个 tproxy 入站开 `auto-rules`；开了 `auto-rules` 的 tproxy 和开了 `auto-route` 的 TUN 不能同时用（两者都要接管本机流量，策略路由互相干扰）。
- fake-ip 地址池不能和 `route-exclude` 重叠，也不能和回环、组播、本网这些地址重叠。IPv6 地址池而 `listen` 是 `0.0.0.0` 时告警。

---

## 2. 入站：socket 和原目标

### 2.1 监听

TCP 监听 socket 和 UDP socket 绑同一个地址，都设 `SO_REUSEADDR`、`IP_TRANSPARENT`（IPv6 的是 `IPV6_TRANSPARENT`），
`[::]` 时关掉 `IPV6_V6ONLY`（双栈，不看系统的 `bindv6only`）。UDP 另开 `IP_RECVORIGDSTADDR`、`IPV6_RECVORIGDSTADDR`
（双栈 socket 收 IPv4 包时报的是 IPv4 的那种，两种都开）。

监听 socket 都打上内核自己 socket 的标记（3.3 的 `$OWN`）。accept 出来的连接继承监听的标记，回给客户端的包（包括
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
  会抢走发给那个服务的包。自动规则本来就不接管发往本机的流量，这种 `from` 只会来自异常的目标、全锥形 NAT 下额外的对端、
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
| `IP_TRANSPARENT`、`SO_MARK`、nftables、策略路由 | `CAP_NET_ADMIN` |
| 回包 socket 绑原目标的端口（53、443 这些低端口） | `CAP_NET_BIND_SERVICE` |

用 root 运行，或者给这两个能力。缺权限时监听、回包的错误里说明要什么。

---

## 3. auto-rules：防火墙和策略路由

### 3.1 组成

1. **策略路由**（netlink）：每种接管的 IP 一条 `fwmark $TPROXY lookup 2023`（优先级 8990），表 2023 里一条
   `local default dev lo`。带这个标记的包被当成发往本机，才能交给透明 socket。规则和路由都标上和 TUN 自动路由一样的
   路由协议号（233），清理时按它找。
2. **nftables**：一张自己的表 `inet scepter_tproxy`，用 `nft -f -` 加载。脚本先建一个空表再删掉、再建新表，整个是一个事务：
   上次没撤掉的同名表被原子地替换，加载失败时什么都不生效。表名带用途，不会和用户自己的表撞名。
3. **锁**：和 TUN 的 auto-route 共用同一个抽象 unix socket 名，同一时间只有一个实例改这些东西。

安装顺序：拿锁 → 删掉 TUN 自动路由留下的规则 → local 路由（REPLACE）和策略路由（已经有就留着）→ nftables（事务里整个替换）。
上次 tproxy 被强杀留下的规则不先删、就地换掉：表还在时它一直给包打接管标记，中间路由没了的话这些包会绕过代理直接发出去。tproxy 入站在所有入站里最后监听，
加规则时监听 socket 和别的入站都已经就绪。撤销顺序相反：先删 nftables 表（流量不再被接管），再删策略路由和 local 路由，
最后放锁。实例被直接 drop（不经 `stop`）时也先撤销这些，再中止任务。

### 3.2 规则

`$P` 监听端口，`$TPROXY` = `0x2023`，`$OWN` = `0x2022`（内核自己 socket 的标记，和 TUN 的自动路由同一个）。
下面是同时接管 IPv4、IPv6、本机流量和 `br-lan`，有 fake-ip 地址池时生成的规则（集合里的网段和用户的
`route-exclude` 合并、去重后写入）：

```nft
table inet scepter_tproxy {
  set bypass4 { type ipv4_addr; flags interval; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10,
      127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 224.0.0.0/3, <route-exclude> } }
  set fake4 { type ipv4_addr; flags interval; elements = { 198.18.0.0/15 } }
  set bypass6 { type ipv6_addr; flags interval; elements = { ::/127, ::ffff:0.0.0.0/96, fc00::/7, fe80::/10,
      ff00::/8, <route-exclude> } }
  set fake6 { type ipv6_addr; flags interval; elements = { fc00::/18 } }
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    meta l4proto != { tcp, udp } return
    meta mark 0x2022 return
    iifname "lo" meta mark != 0x2023 return       # local: false 时没有这条
    iifname != { "lo", "br-lan" } return          # local: false 时集合里没有 lo
    ct direction reply return
    fib daddr type { local, broadcast, multicast } return
    ip daddr @fake4 jump divert
    ip6 daddr @fake6 jump divert
    ip daddr @bypass4 return
    ip6 daddr @bypass6 return
    jump divert
  }
  chain divert {
    meta nfproto ipv4 meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:$P meta mark set 0x2023 accept
    meta nfproto ipv6 meta l4proto { tcp, udp } tproxy ip6 to [::1]:$P meta mark set 0x2023 accept
    counter drop
  }
  chain output {
    type route hook output priority mangle; policy accept;
    meta l4proto != { tcp, udp } return
    meta mark 0x2022 return
    ct direction reply return
    fib daddr type { local, broadcast, multicast } return
    ip daddr @fake4 meta mark set 0x2023 return
    ip6 daddr @fake6 meta mark set 0x2023 return
    ip daddr @bypass4 return
    ip6 daddr @bypass6 return
    meta mark set 0x2023 return
  }
}
```

- **tproxy 写回环地址。** 内核先按包的四元组找已建立的 socket，找不到时按 tproxy 写的地址和端口找监听的。不写地址的话
  按收包网卡的主地址找，网卡没有地址时退回包的目标地址，可能找到绑在那个地址上的回包 socket（2.4）。写死回环地址，
  通配的监听（`0.0.0.0`、`[::]`）一定能接住，回包 socket 一定不会被找到。所以开了 `auto-rules` 时 `listen` 要是未指定地址。
- **找不到监听时丢掉**（`counter drop`）：tproxy 没找到 socket 时这条规则后面的部分不执行，落到下一条。不丢的话，
  内核没在运行（被强杀）时，从网卡进来的转发流量会被直接转发出去，绕过代理。代价是被强杀后规则留着、流量不通，直到
  下次启动清掉，或者手动 `nft delete table inet scepter_tproxy`。
- **本机流量**（`local`）：OUTPUT 上只能打标记。`type route` 链改了标记后系统重新查路由，命中 `local default dev lo`，
  包从 lo 进 PREROUTING，再交给监听 socket。PREROUTING 上 lo 进来的只认带接管标记的；不接管本机流量时 lo 进来的一律不管。
- **fake-ip 地址池排在保留网段前面**：常用的 IPv6 地址池 `fc00::/18` 在唯一本地地址 `fc00::/7` 里面，按保留网段放过的话，
  拿到假 IPv6 的连接永远不会被接管。
- **防回环**：
  - 内核自己连出去的 socket、监听 socket、回包 socket 都打 `$OWN`，两条链第一件事就放过它；
  - `ct direction reply` 放过本机其他服务的回包（SSH、Web 服务回给外面的客户端）和普通转发连接的回程，它们不该被接管；
  - 发往本机地址、广播、组播的不接管（`fib daddr type`，在 OUTPUT 上也能用）。
- **只接管 IPv4**（`listen: 0.0.0.0`）时两条链开头加 `meta nfproto != ipv4 return`，不生成 IPv6 的集合、tproxy 和策略路由，
  IPv6 的包不会被送到 lo 上又没人接。
- **标记会覆盖整个 32 位的 mark**，和 TUN 的自动路由一样。别的程序（多 WAN、VPN）也用 fwmark 时可能冲突；
  不把包的标记同步进 conntrack 的标记（那样会把接管标记带到回包上）。
- **DNS**：53 端口的流量和别的一样被接管，用路由规则 `hijack-dns`（按入站、端口）交给 DNS 模块，回包的源地址是客户端原来问的
  服务器。注意发往局域网、本机 DNS 的查询在保留网段里，不被接管：比如应用问 127.0.0.53，系统的 DNS 服务再问 192.168.1.1，
  两段都不经过 Scepter。要接管就把系统 DNS 改成一个公网地址，或者另开一个 direct 入站当 DNS 服务器。
- **不改 sysctl。** TPROXY 本身不需要转发（被接管的包是本机收的），但当网关时不接管的流量（局域网、`route-exclude`）要靠系统转发：
  写了 `interfaces` 而系统没开 `ip_forward`（或 IPv6 的 `forwarding`）时告警一次。
  `rp_filter` 用默认值就行；`src_valid_mark` 保持 0（反向路径检查带上接管标记会查到 lo）。

### 3.3 内核自己的 socket

配了 tproxy 入站（不论开没开 `auto-rules`）时，和 TUN 的 auto-route 一样创建 `platform::Network`，交给 `Dialer`：所有出站、
DNS 上游、健康检查、WireGuard、规则集刷新的 socket 都打 `$OWN`。手动写规则时，OUTPUT 里也要先放过这个标记，否则 Scepter
自己的连接会被接管回自己。`Network` 同时监控默认网卡，换了时关掉已有的连接和 UDP 映射。

实例启动之前下载规则集（CLI 先下载缺的再启动）用的 socket 也打 `$OWN`：上次被强杀留下的规则还在时，不打标记的连接
会被接管进已经不存在的监听，下载失败、实例启动不了，也就没机会清掉那些规则。

### 3.4 清理

被强杀时规则留着。下次启动时：
- tproxy（开了 `auto-rules`）：见 3.1 的安装顺序，就地替换。上次接管过 IPv6、这次只接管 IPv4 时，删掉 IPv6 的那份。
- TUN 的自动路由：拿到锁之后，tproxy 的策略路由（优先级 8990）还在时，先删表（幂等的事务：先建一个空表再删），
  再删它的策略路由；然后删 local 路由，最后删所有标着协议号 233 的规则。表总是在策略路由加好之后才加、删掉之后才删，
  所以策略路由不在就不会有表，不用调 `nft`：没用过 tproxy 的系统上，TUN 不依赖 `nft` 命令和它的权限。先删表：表还在时
  它会一直打接管标记。删表失败时报错，不在旧的接管还在时装新的。系统没有 IPv6 时删 IPv6 路由、规则的 `EAFNOSUPPORT`、
  `EOPNOTSUPP` 不算错。
- 正常退出删表失败时，策略路由也留着（表还在打标记，路由没了这些包会直接发出去），下次启动再清。
- 别的配置（没有自动接管）不碰这些规则：要么用上面两种启动一次，要么按用户文档手动清掉。

实例启动之前下载规则集也会被留下的规则接管，所以只要配置里有 tproxy 或 TUN 的自动路由，下载的 socket 都打 `$OWN`（3.3）。

失败：
- 没有 `nft` 命令：报错说明要装 nftables。内核缺 `nft_tproxy`、`nft_fib`、`nf_conntrack` 这些模块时，加载事务失败，报错带上 nft 的输出。
- `listen: "[::]"` 而系统关了 IPv6：加 IPv6 路由失败，报错提示改成 `0.0.0.0`。不悄悄退回只接管 IPv4。
- 中途失败：开始时已经有上次留下的规则，就什么都不撤（旧的接管照旧丢包，不让流量漏出去，下次启动再换）；没有时撤掉这次
  加的策略路由和路由（nftables 是一个事务，失败了就没加上）。
- 表 2023、优先级 8990 归 Scepter 用：local 路由用 REPLACE 加，会覆盖表 2023 里别人的同一条路由。

### 3.5 要求

- 上游内核 5.2 起有规则里用到的东西（inet 表的 `type route` OUTPUT 链；nftables 的 TPROXY 在 4.19 就有）；
  nftables 0.9.1 起有 TPROXY 语句。发行版可能把功能移植到旧内核，实际以规则能不能加载为准。
- 规则用外部的 `nft` 命令加载。用 root 运行最简单；不用 root 时，`nft` 子进程也要有 `CAP_NET_ADMIN`：只给 Scepter
  的可执行文件设 file capabilities 不够（子进程不继承），要由服务管理器给可继承的能力（systemd 的 `AmbientCapabilities`）。

### 3.6 手动规则

不开 `auto-rules` 时内核只打开透明 socket。规则按 3.2 写，要点：
- OUTPUT 和 PREROUTING 都先放过 `$OWN`（0x2022）。Scepter 主动连出去的 socket 和 tproxy 入站的监听、回包 socket 都打了它。
- 保留 `ct direction reply return`：socks、direct 这些入站回给客户端的包不打标记，靠它放过。
- 接管标记换成别的值时策略路由跟着换；tproxy 写回环地址、`listen` 用未指定地址。

---

## 4. 代码

- `src/inbound/tproxy/`：`linux.rs` 是监听、TCP accept、UDP 收包和原目标、回包 socket 缓存；`orig.rs` 按字节解析控制消息（各个系统上都能测）。
- `src/platform/nft.rs`：生成 nftables 脚本的纯函数、网卡名和网段的检查，有单元测试。
- `src/platform/linux.rs`：策略路由、local 路由、加载和删除 nftables 表、锁、清理残留；`Takeover::tproxy` 持有它们，drop 时撤销。
- `src/config/build.rs`：`check_tproxy`（第 1 节的检查）；fake-ip 的检查认 tproxy 的自动规则。
- `src/instance.rs`：有 tproxy 入站时创建 `Network`；tproxy 最后监听；drop 时先撤销系统修改。

## 5. 测试

- 单元测试（任何系统）：nftables 脚本（接管范围、地址种类、fake-ip 排在前面、合并网段）、控制消息解析（完整长度、地址族、
  v4 映射、scope）、配置检查。
- Linux 上有 root 和 `nft` 时：`platform::linux::tests::nft_accepts_scripts` 用 `nft --check` 检查各种组合生成的脚本（双栈、
  只有 IPv4、只接管本机、只接管转发、`route-exclude` 是整个地址空间）。
- Linux 交叉编译、clippy：`cargo zigbuild --target x86_64-unknown-linux-musl`、`cargo-zigbuild clippy --target x86_64-unknown-linux-musl`。
- 端到端（`tests/linux/tproxy.sh`，要 root、iproute2、nftables、python3）：客户端、网关、远端三个网络命名空间（名字带这次运行的
  后缀），网关上跑 Scepter，等日志里的"已启动"再测。
  - 开始之前确认网关直接转发（远端看到的对端是客户端）；
  - 双栈：TCP、UDP 的 IPv4 和 IPv6 被接管（远端看到的对端是网关），UDP 回包的源地址是原目标（客户端用 connect 过的 socket 收），
    规则拒绝收到 RST，IPv4、IPv6 的 DNS 劫持，拿到假 IP 再连，直接连监听端口被关掉；本机流量的 TCP、UDP、IPv6 也被接管
    （用规则拒绝、DNS 劫持证明，远端看到的地址分不出来）；策略路由让带接管标记的包查到 local 路由；
  - 正常退出后规则全部撤掉、流量恢复直接转发；
  - 被强杀后规则留着，转发流量超时（不是被直接转发），`divert` 链的 drop 计数增加；再次启动就地替换，全部重测；
  - 双栈被强杀后改成只接管 IPv4：IPv6 直接转发，上次留下的 IPv6 策略路由被删掉。
