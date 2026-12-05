# 嗅探（sniff）

配置范本：[config.yaml](../../config.yaml)（设计草稿：[config.yaml](config.yaml)）　TUN 接管方式：[tun.md](tun.md)　拒绝：[reject.md](reject.md)　连接表：[connections.md](connections.md)

目标是 IP 的连接（TUN 下不用 fake-ip、应用自己写死 IP、浏览器自己做 DoH）路由时没有域名，域名规则用不上。
real-ip 反查（`dns.reverse-mapping`）只认得经过我们 DNS 的查询。嗅探从连接的首包里取出客户端要访问的域名：
TLS ClientHello 的 SNI、HTTP/1 的 Host、QUIC Initial 里 ClientHello 的 SNI。

---

## 1. 别人怎么做

| | sing-box | mihomo |
|---|---|---|
| 写法 | 路由规则动作 `action: sniff`（`sniffer` 列表、`timeout`），不终止，命中后继续匹配 | 全局 `sniffer` 段：开关、每种协议的端口和 `override-destination`、`force-domain`、`skip-domain`、`skip-src/dst-address`、`parse-pure-ip`、`force-dns-mapping` |
| 什么时候嗅 | 规则走到那一条时；嗅过一次就不再嗅 | 进路由之前；目标已经是域名时默认不嗅（`force-domain` 例外） |
| 结果 | 写进 `metadata.Domain`，只给规则匹配，出站还是连原来的目标（旧的 `sniff_override_destination` 已经删了） | 默认改写目标（`override-destination: true`），否则只记 `SniffHost` 给规则用 |
| TCP 读首包 | 读一次判一次，不够再读，共用一个时限（默认 300ms），缓冲 16 KiB | `bufio.Peek`，首字节最多等 1 秒，最多 64 KiB；失败的目标记进 LRU，多次失败后跳过 |
| QUIC | CRYPTO 帧按偏移拼，不够就把碎片记在 metadata 上，等下一个包 | 包一层 sender 攒包，按偏移写进有界缓冲（位图记覆盖），最多等 3 秒 |
| 跳过 | 服务器先说话的端口（SMTP、IMAP、POP3） | 端口白名单、`skip-domain`（看嗅出的名字） |

sing-box 值得借的是**由规则顺序决定哪些连接值得读首包**；mihomo 值得借的是 `skip-domain`（ECH 的公共名）
和"攒着的原始包"与"QUIC 明文重组"分开。

## 2. 写法

和 `override` 一样是**修饰**（不是终点）：只写 `sniff` 的规则嗅完从下一条接着匹配，后面的规则就能用嗅出的域名。

```yaml
route:
  rules:
    - match: { port: 53 }
      action: hijack-dns
    # 能在 SYN 上确定的终点写在前面：这些连接不等首包，WireGuard 还能直通
    - match: { ip-cidr: 10.20.0.0/16 }
      outbound: corp-wg

    - match: { network: tcp, port: [80, 443, 8080, 8443] }
      sniff: { protocol: [tls, http] }
    - match: { network: udp, port: 443 }
      sniff:
        protocol: quic
        skip-domain: [+.cloudflare-ech.com]   # ECH 的外层 SNI 只是公共名，不要

    - match: { rule-set: geosite:cn }
      outbound: direct
    ...
```

- `protocol`：`tls`、`http`、`quic`，一个或列表，必填。`tls`、`http` 只对 TCP，`quic` 只对 UDP：
  对这条连接的网络一个都不适用的规则不读首包，接着往下匹配。
- `timeout`：最多等多久（从开始读首包起），默认 300ms，最长 2 秒。
- `skip-domain`：嗅出的名字命中（写法和 `match.domain` 一样）就当没嗅出。用来排除 ECH 的公共名：
  客户端用 ECH 时外层 SNI 是公共名，而 GREASE 让"带 ECH 扩展"不能说明真的用了 ECH，只能按名字排除。
- 不能和 `outbound`、`action`、`override` 写在同一条：嗅出的域名只影响**后面**的规则；
  和 `override` 的先后不清楚，要的话拆成两条。
- `protocol` 和规则的 `network` 一个都对不上（比如 `network: udp` 配 `tls`）时加载配置报错。
- 只想对某些入站嗅探，在 `match.inbound` 里列出它们（比如只列 TUN，socks5 就保留"连上才回复"，见 4.1）。

**为什么用规则而不是全局段。** 规则本身就能表达"哪些连接要嗅"（入站、端口、网段、规则集），不用另造
端口白名单、`skip-dst-address`；它还决定了"从哪里开始用嗅出的域名"：前面已经能确定终点的连接根本不等首包。

## 3. 语义

1. **只嗅目标是 IP 的连接。** 目标已经是域名（socks5 给的域名、fake-ip 换回的、`override` 改写成域名的）时跳过：
   这些更可信（[tun.md](tun.md) 4.2 第 4 条的表）。
2. **结果只是提示。** 写进 `meta.domain_hint`，只给后面规则的域名条件（和规则集的域名条目）用；IP 条件、出站还是看原来的 IP。
   和 real-ip 反查是同一个槽位：嗅出的覆盖反查的（它来自这条连接本身）；没嗅出就留着反查的。
   不提供 `override-destination`：SNI、Host 是客户端随便写的，拿它换拨号目标会改变共享 CDN 上的实际落点
   （伪造 SNI 就能把连接引到别处），UDP 的通道、回包也要跟着变。需要按域名转发的，后面写规则显式 `override`。
3. **一条连接只读一次首包。** 第一条起作用的嗅探规则读；后面再遇到嗅探规则不再读（不管上次嗅出没有）。
4. **ICMP** 跳过嗅探规则。
5. **出站模式**：全局、直连模式下规则只扫到最后一条劫持或改写为止（[mode.md](mode.md)），嗅探规则不延长这个范围；
   范围内的嗅探规则照常起作用。范围是按规则位置粗算的：在范围里不等于嗅出的域名一定影响结果
   （后面的劫持、改写可能和这条连接的端口无关）。这时的代价不止白等首包：停在嗅探的连接要先接住再拨号，
   全局出站是 WireGuard 时不能直通（endpoint.md），socks5 也提前回复成功（4.1）。要避免，嗅探规则的 `match`
   写窄一点（端口、入站）。
6. **连接表**：域名来源多三种 `tls`、`http`、`quic`（原来有 `fake-ip`、`hint`）。

## 4. 路由分两段

路由走到起作用的嗅探规则时停下，交出"要首包"和恢复点（下一条规则的序号、模式、已经查过的记录类型）。
调用方拿到首包、嗅完，带着提示从恢复点接着匹配。前一段的结果（反查、`override`、解析出的 IP）都留在 Metadata 上；
只在最后裁定时选节点（`pick`）、写连接表和路由日志，load-balance 不会轮转两次。
没有嗅探规则的配置不受影响：路由一次走完，和现在一样。

### 4.1 TCP

| 入站 | 首包什么时候有 | 做法 |
|---|---|---|
| TUN | SYN 上路由时还没有载荷 | 判决停在嗅探：照常分转换端口、把 SYN 交给系统栈，交接表里放"待续判"；accept 后读首包、续判、拨号 |
| direct（端口转发） | 连上就发 | 读首包、续判、拨号 |
| socks5 CONNECT（目标是 IP） | 回复成功之后客户端才发 | 只有停在嗅探的：先回复成功，再读首包、续判、拨号。首判就裁定了的照旧连上才回复（拒绝回 `0x02`） |
| WireGuard 对端主动的 TCP | 握手完才发 | 读首包、续判、拨号 |

三种都落到同一处：`Tunnel::connect` / `connect_routed` 遇到待续判时返回"待嗅探"的对端（不拨号），
`Tunnel::serve` 读首包、续判、拨号。读到的字节包一层回放给后面的转发（或 DNS 劫持），上行流量照常只在转发时记一次。

代价（只有走到嗅探规则的连接才有）：
- 续判出的拒绝发生在握手之后：`default` 发 RST（系统 TCP 零 linger 关闭，WireGuard 用户态栈 abort），`drop` 照常等。
- TUN：续判出的 WireGuard 节点不能再直通（直通只能在 SYN 上决定），走用户态协议栈。
- socks5：之后的拒绝、拨号失败只能断开，回复不了失败（sing-box 的 socks 入站也是要读首包时才提前回复）。
  不想要的，嗅探规则的 `match.inbound` 不列 socks 入站。
- `CONNECT_TIMEOUT` 从路由开始算，包括等首包；等完首包已经到期的直接结束，不再续判。
- 等首包时收到的关闭请求优先：不再续判、记拒绝、拨号。

### 4.2 读首包

- 数据一到就判一次：嗅出、确定不是就停；不够（TLS 记录、HTTP 头还没收全）接着读。
- 时限 `timeout`；最多读 16 KiB + 5 字节（一个最大的 TLS 记录连记录头；HTTP 头也够了；Chrome 带 ML-KEM 的 ClientHello
  不到 2 KiB）。尽力而为：拆成多个记录的超大 ClientHello 可能读不全，当没嗅出。
- 读出错：连接结束。超时、读满、读到 EOF：当作没嗅出，接着路由。过了时限才读到的字节照样转发，但不拿来嗅探：
  结果不随"读先就绪还是时限先到"的调度先后变。EOF 不算出错：客户端可能只是关了写方向（半关闭）
  还在等回应，读出的字节照样转发。
- 每读到一段就把整个前缀重新解析一次。首包一般一两次就读全了，最多 16 KiB，不值得做增量解析。
- 一个字节都没读到（服务器先说话）时不留着预留的缓冲。

服务器先说话的协议（SMTP、MySQL）每条连接都要白等到超时，所以示例按端口限定。mihomo 记失败目标的 LRU 先不做。

### 4.3 UDP（QUIC）

UDP 的路由在 NAT 映射的子任务里做（[udp/mapping.rs](../../src/tunnel/udp/mapping.rs)），首包就是让 flow 建起来的那个包。

- 路由任务停在嗅探时把 Metadata 和恢复点交回映射，flow 进入"嗅探中"：攒着的包挨个喂进嗅探器，之后到的包也是先攒着、再喂。
- 嗅出、确定不是、攒满（现有的 8 个）、超时就起续判任务，之后和现在一样（建通道、按顺序发出攒着的包）。
  过了时限才到的包同样不拿来嗅探。攒着的包先判，判不完才起定时器（flow 收不到下一个包也要醒），结果按 flow 编号认，和路由结果一样。
- 嗅探中的 flow 占着"同时路由"的名额（每个映射 16 个），flow 删掉、续判时还回去；首判开始时定的期限（`CONNECT_TIMEOUT`）
  一直用到续判结束，不重新算。嗅探器的状态放在 flow 上，flow 删掉就没了。
- 一个 flow（来源、目标）只判一次：同一对地址上的多个 QUIC 连接共用结果，和现在一样。被拒绝的目标照旧记 10 秒
  （[reject.md](reject.md) 第 6 节），这期间发往它的新 QUIC 连接（新的连接 ID、别的 SNI）也直接丢。

## 5. 解析器

都是纯函数，输入字节，输出"嗅出（域名）/ 还要更多 / 不是"，在 `src/sniff/`，不碰网络。

- **TLS**（`tls.rs`）：ClientHello 可以跨多个记录、多个 TCP 段；一个记录装下的（常见）直接在原数据上解析。
  取 `server_name` 的 host_name。
- **HTTP/1**（`http.rs`）：先比请求方法（别的协议在这一步就分出来，不会一直等），再用 `httparse` 解析请求头，取 `Host`，去掉端口。
- **QUIC**（`quic.rs`）：v1（RFC 9001）、v2（RFC 9369）的 Initial。按目标连接 ID 推出初始密钥（HKDF-SHA256），
  去头部保护（AES-128-ECB）、解密（AES-128-GCM），取 CRYPTO 帧按偏移拼成 ClientHello，交给 TLS 的解析。
  一个数据报里粘着的几个包都看；Chrome 的 ClientHello 超过一个包，CRYPTO 帧还会打乱、拆碎、重叠，所以按偏移重组：
  一块缓冲加收到的区间表，最多 16 KiB、32 段，重叠部分要和收过的一样（对不上就放弃这次提示）。
  只收第一个解开的包所属的握手（版本、目标连接 ID）：同一对地址上别的 QUIC 连接的 CRYPTO 不拼进来。
  先做长度检查再推密钥；解开了但帧不对的（只有客户端自己能做到）放弃这次提示。
  包号用线上的截断值：收到服务器的确认之前客户端的包号都是完整编码的（RFC 9000 17.1），只嗅头几个包，够用。
  加密用现有的 BoringSSL，不加依赖。
- **SNI**：扩展表要整个合法，`server_name` 只能有一个，里面的 host_name 也只能有一个。
- **Host**：恰好一个；端口只能是数字；absolute-form、CONNECT 的请求目标里的 authority 和 Host 不一样时不要（接收方以前者为准）。
- 嗅出的名字要像域名：ASCII 字母、数字、`-`、`_`、`.`，不超过 253 字节，每段 1 到 63 字节，不是 IP，normalize 过。

测试样本：RFC 9001 附录 A 的 Initial、RFC 9369 的 v2 密钥、真实 Chrome 的 TCP ClientHello 和 QUIC Initial（`src/sniff/testdata`）。

## 6. 性能

- 没有嗅探规则：零开销。有也只对走到那条规则、目标是 IP、网络对得上的连接起作用。
- TCP 首包读进一块缓冲（从 4 KiB 起），嗅完原样回放。
- QUIC 只解密 flow 的前几个包（嗅探中才看），密钥按目标连接 ID 缓存，路由定了之后的包不看。

## 7. 不做（以后再说）

- 改写目标（`override-destination`）：见第 3 节第 2 条。
- 失败目标的记忆（mihomo 的 LRU）。
- 更多协议（DNS、BitTorrent、STUN、SSH……）、按协议匹配的条件（sing-box 的 `protocol: quic`）。
- 按 ECH public name 自动排除（sing-box 记下客户端问过的 HTTPS 记录）。
