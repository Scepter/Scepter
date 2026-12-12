# hysteria2 出站（QUIC）

Hysteria 2 是跑在 QUIC 上的代理协议：先用一个 HTTP/3 请求认证，之后每条 TCP 是一个 QUIC 双向流，UDP 走 QUIC datagram（RFC 9221）。
它的特点是"带宽由用户说了算"：写了上行带宽时按固定速率发（Brutal），丢包不减速。协议规范见 Hysteria 项目的 PROTOCOL.md。

这一版只做出站（客户端）。

---

## 1. 配置

```yaml
outbounds:
  - tag: hy
    type: hysteria2
    server: hy.example.net:443       # host:port，IPv6 写成 [::1]:443
    server-resolver: local            # 同 trojan
    password: secret                 # 认证用的密码（Hysteria-Auth）
    udp: true                        # 默认 true
    up: 50 mbps                      # 上行带宽，不写 = 自己探测（BBR）
    down: 200 mbps                   # 下行带宽，告诉服务器；不写 = 0（服务器自己探测）
    hop-ports: 20000-50000,8443      # 端口跳跃，可以不写
    hop-interval: 30s                # 默认 30s，最短 5s
    obfs: { type: salamander, password: obfs-secret }
    tls:                             # 可以不写
      server-name: cert.example.org  # 默认 server 的主机名
      trusted-certificate: |         # 只信任这些（PEM）；和指纹、insecure 四选一
        -----BEGIN CERTIFICATE-----
        ...
      # certificate-sha256: "ab:cd:..."  # 或者只按服务器叶子证书（DER）的 SHA-256 认
```

| 字段 | 规则 | 理由 |
|---|---|---|
| `password` | 必填，非空，字符串（同 trojan，错误里不带值），不能有控制字符（要放进 HTTP 头） | 协议规定 |
| `up`、`down` | 写成 `数字 单位`，单位 `bps`、`kbps`、`mbps`、`gbps`、`tbps`（比特每秒，十进制，不分大小写，可以不加空格）。没有单位的数字报错 | 分不清是比特还是字节的写法一律不收 |
| `hop-ports` | 逗号分隔的端口和闭区间（`a-b`），和 `server` 的端口取并集。`hop-interval` 只有写了它才能写 | `server` 仍是一个合法的 `host:port`，DNS、SNI、DNS 依赖检查都不用改 |
| `obfs` | 现在只有 `salamander`，密码至少 4 字节 | 和协议的参考实现一样 |
| `tls` | 和别的节点同一个块（[tls.md](tls.md) 第 6 节）。`enabled` 可以不写，写 `false` 报错，`alpn` 不能写（都是协议限制：QUIC 只能跑在 TLS 1.3 上，认证是 HTTP/3 请求，ALPN 只能是 `h3`）；`client-fingerprint`、`ech` 暂不支持 | 不让用户以为能关掉 TLS 或换 ALPN |
| `tls.certificate-sha256` 等 | 服务器身份四选一（tls.md 6.2）。指纹在握手里校验，对不上握手就失败，密码不会发出去 | 不能把密码发给冒充的服务器 |
| `detour` | 出站的 tag（节点或分组）：QUIC 的包经它的报文通道发出，见 [layers.md](layers.md) 第 8 节。不写是本机直接发 | 下一跳只要能转发 UDP |

`limits` 多一项 `quic-window`（README 4.7），见第 5 节。

---

## 2. 分层和选型

```
Node(hysteria2) ─ outbound/hysteria2.rs：连接管理、认证、TCP 流、UDP 会话
  ├ protocol/hysteria2.rs：TCPRequest/Response、UDPMessage、分片重组、padding、Salamander（只编解码）
  ├ protocol/h3.rs：HTTP/3 帧、QPACK（只用静态表）、Huffman 解码
  └ quinn（QUIC，用 fork，见本节最后）
      ├ transport/quic/crypto.rs：TLS 和包保护（BoringSSL）
      ├ transport/quic/cc.rs：拥塞控制（BBR，认证后可能换成 Brutal）
      └ transport/quic/socket.rs：UDP socket（受保护、端口跳跃、混淆）
```

| 选择 | 理由 | 没选的 |
|---|---|---|
| **quinn 0.11**（不开 rustls、ring），**自己写 BoringSSL 加密后端** | 拥塞控制可以自己装（`ControllerFactory`），认证后才知道要不要 Brutal 时也能切换；流、datagram、定时器现成；UDP socket 可以换成自己的（`AsyncUdpSocket`）。加密后端约 600 行：BoringSSL 的 QUIC 回调（`SSL_QUIC_METHOD`）接到 quinn 的拉取式接口，包保护、头部保护、初始密钥、密钥更新、Retry 校验都用 BoringSSL 的原语。生产代码里还是只有 BoringSSL 一个 TLS 库，证书校验和 TCP 上的 TLS 共用（`Connector::quic`） | quiche：和 BoringSSL 共用也方便，但拥塞控制只能在握手期间选，认证后换不了（违反规范对 `auto` 的要求），要 fork 它；流的读写、定时器、驱动循环都要自己写 |
| | | rustls：生产代码多一套 TLS 和证书校验 |
| **自己写最小的 HTTP/3** | 只需要一个请求。现成的 H3 库会接管所有双向流（认证后的代理流不是 HTTP/3 请求），还会因为开了 QUIC datagram 去声明 H3 DATAGRAM，服务器就会把 datagram 当成 H3 的来读 | h3 crate、quiche::h3 |

加密后端的验证：RFC 9001 附录 A 的向量；测试服务端是 quinn + rustls（另一套 TLS 实现）；和协议的参考实现的服务端互通（第 8 节）。
`read_handshake` 按 quinn 现有的密钥级别把 CRYPTO 数据交给 BoringSSL，不问 BoringSSL 想读哪一级：同一个包处理到一半时 BoringSSL 可能已经升级，
对方多发的旧级数据要被拒绝，而不是当成新一级的。

**quinn 用 fork**（`third_party/scepter-quic`，基于上游的 0.11.x 维护分支；根 `Cargo.toml` 的 `[patch.crates-io]` 换掉整棵依赖树里的 quinn）。
quinn-proto 里加了三处，各自一个提交、带测试：接收端 ACK 抽稀（第 5 节）；拥塞窗口或 pacing 挡住数据时，到期的 ACK 照样单独发出；
控制器可以指定 pacing 速率（第 4 节）。后两处以前做不到，Brutal 的节拍只能靠 socket 里的令牌桶：它拒掉的是 quinn 已组好的包，
被挡住的包重发之前 quinn 不生成下一个包，欠的 ACK 也一起等，上行限得很低、同时下载时下行被拖慢；拥塞窗口满时 quinn 自己也一样。
上游的情况（2026-12）：纯 ACK 豁免有已批准、未合并的 PR（quinn-rs/quinn#3013，基于 0.12 的 main）；控制器指定速率、接收端抽稀都没有，
相近的提议（#2543，三种 pacing 速率模式）维护者嫌配置太多。新功能只进 0.12，0.11.x 只回移修复。
fork 的代价是上游每次发版（尤其是安全修复）都要自己 rebase，所以每处改动都小而独立；上游有了对应的功能就换回去。

---

## 3. 连接和 TCP

**一个节点一条连接**（写了 detour 时一条路径一条，见 [layers.md](layers.md) 第 8.2 节）。 所有 TCP、UDP 共用一条认证过的 QUIC 连接（每条连接自己一个 UDP socket、一个 quinn `Endpoint`）。
第一次用时才建（`build` 不起任务），同时来的请求只建一条（异步锁）；断了（空闲超时、对方关闭、服务器发 GOAWAY 或关了控制流）下一次用时重建。
换下来的旧连接不主动关：每条 TCP 流、每个 UDP 会话都拿着自己的连接，旧连接等它们都结束才关；节点另外记着所有还活着的连接（弱引用），换网、停止时一起关。
连接断了（对方关闭、空闲超时）时它的看守任务立刻把它从节点上摘掉，节点之后没人用也不会一直拿着它的 socket 和发送队列。
"现在的连接"、所有连接的登记、代次、停止标记在同一把锁里：发布新连接和换网、停止的清理不会交错。
开流要等流名额时，服务器发了 GOAWAY 就不再等，换新连接（请求还没发；旧连接不关，上面还有别的流）。
用的是之前的连接、开流时发现它刚断了（手机休眠后 NAT 过期）就换一条新的重试一次：请求没被处理，不会让目标收到两次。
只有"连接断了"算这一种；单个流被服务器 STOP_SENDING 只是这个流失败，不动整条连接。

**建连：** 解析 `server`（`server-resolver`，取第一个地址；跳端口时随机挑一个端口）→ 受保护的 UDP socket（`Dialer::udp`）→ QUIC 握手 →
检查 ALPN 是 `h3`（证书指纹在握手里已经校验过）→ 认证 → 选拥塞控制。整个过程在调用方的时限里（Tunnel 的 10 秒拨号时限、健康检查的时限）。

**认证：** 控制流（单向流类型 0）发 SETTINGS（QPACK 动态表容量 0、阻塞流 0），一直开着；第一个双向流发 `POST /auth`
（`:authority hysteria`，`hysteria-auth`、`hysteria-cc-rx: down 的字节/秒`、256 到 2048 字节的随机 `hysteria-padding`），然后 FIN。
读到最终的 HEADERS（跳过 1xx，最多读 64 KiB）就判断：233 是成功，别的状态码是 `PermissionDenied`（"认证失败（HTTP 状态 404）"），
不读正文（伪装的网站可能一直发）。应答的字段可能是 Huffman 编码的（参考实现的服务端都编），引用动态表的报错。
`Hysteria-UDP` 不是 `true` 当作不支持 UDP；`Hysteria-CC-RX` 没有当作 `auto`。
对方开的单向流（它的控制流、QPACK 流）读了丢掉，只在控制流里按帧看 GOAWAY（大的帧边读边跳过，不缓存）。控制流被关掉是 HTTP/3 的连接错误，关掉连接。
读单向流从认证之前就开始（对方在应答前关掉控制流时认证立刻失败），各个流在同一个任务里轮询，不另起任务。
认证的应答一共最多读 64 KiB（跳过的 1xx、别的帧也算），一个头部块最多 128 个字段、解出来最多 64 KiB。

**TCP：** 每条连接一个双向流，写 TCPRequest（`0x401`、`host:port`、64 到 512 字节的 padding），**等 TCPResponse** 再返回流
（地址、消息 2 KiB、padding 4 KiB 的上限同参考实现）。服务器连不上目标时，错误标成"下一跳连这个目标失败"（socks 入站回复 5）。
和回答一起读到的目标数据留在流里先交出去。

**半关闭：** 不做。`poll_shutdown` 把整条流关掉：发 FIN；之后读交出已经到了的数据，读到要等时 STOP_SENDING 不再收、交出 EOF（不等对方），转发的另一个方向随之结束（之后再写返回 `BrokenPipe`）。
协议的参考实现的服务端在任一方向复制结束时本来就关掉两个方向，它的客户端也从不半关闭；另一个独立实现的客户端也是这样整条关掉。
ws 也是这样（trojan.md 3.1）。以前只记"写方向关了"、不发 FIN，下行再等 120 秒空闲：要等客户端先关的目标（客户端关了、服务器还开着 keep-alive，很常见）
每条连接都占着 `tcp-connections` 名额两分钟，短连接一多名额就耗尽，新连接全被拒。代价是关了写方向之后才回复的服务（`nc -N` 一类）收不到回复。

---

## 4. 拥塞控制

认证请求带 `down`；应答的 `Hysteria-CC-RX` 是服务器能收多快。客户端按参考实现的规则选：

| 服务器 | 我们的 `up` | 发送 |
|---|---|---|
| `auto` | 任意 | BBR（服务器要求客户端自己探测） |
| `0`（不限） | 没写 | BBR |
| `0` | `U` | Brutal，`U` |
| `R` | 没写 | BBR |
| `R` | `U` | Brutal，`min(U, R)` |

quinn 建连时就从 `ControllerFactory` 建好控制器，之后不能换，所以装进去的是一个"开关"控制器：先转给 quinn 的 BBR，认证后（`Handle::use_brutal`）转给 Brutal。
Brutal 按参考实现的算法：确认率是最近 5 秒确认的占（确认 + 丢失），样本不到 50 个包算 1，最低 0.8；目标速率 `bps / 确认率`；
窗口 `速率 × (RTT + 25ms) × 2`。和参考实现的不同：

- **节拍按 Brutal 的速率。** quinn 的 pacer 原本只按"窗口 / RTT"放行，Brutal 的窗口是 2 倍的量，会快一倍。
  fork 给控制器加了 `pacing_rate_bytes_per_second`（默认没有，照旧按窗口）：Brutal 返回 `速率 / 确认率`，pacer 按它放行。
  突发上限 2ms 的量（10 到 256 个包）；额度不够时只等这个包缺的那部分，定时器晚到的时间也算进额度，不会越等越慢。
- **纯 ACK 不受限。** 拥塞窗口满了、或者 pacing 挡住数据时，到期的 ACK 照样单独组一个包发出（RFC 9002 第 7 节：纯 ACK 包不受拥塞控制）。
  上行限得很低、下行很快时，ACK 不会被卡住拖慢下行。
- **确认率按字节算。** quinn 的丢包回调只给丢了多少字节。
- **窗口里的 RTT 加 25ms**（对方推迟 ACK 的默认上限）：quinn 的 RTT 估计扣掉了 ACK 的推迟，RTT 很小时窗口只够一两个包，速率远低于目标。
  窗口只是在途的上限，放宽它不会多发。窗口至少两个包（quinn 在"在途 + 这个包 >= 窗口"时不发）。

---

## 5. UDP

一次 `connect_packet` 是一个会话（32 位 ID，连接内递增）：同一个通道发往不同目标用同一个会话，每个包带自己的地址；
回包按头里的地址交给映射。`first` 不用（hy2 没有建会话的消息），`packet_targets` 原样返回目标（域名交给服务器解析）。
`udp: false`、服务器说不支持 UDP、对方不收 datagram 时 `connect_packet` 返回 `Unsupported`（TCP 照常）。协议没有关闭会话的消息：接收端 drop 时只是不再收它的包。

- **发：** 头 + 数据放得进一个 datagram（quinn 的 `max_datagram_size`，取决于路径 MTU 和服务器声明的上限）就直接发：
  头原地加在 `Held` 的空位里，整个 `Held` 做成 `Bytes` 交给 quinn，预算跟着它，发出或被挤掉时才还。
  放不下就分片（整条连接共用一个递增的非 0 包 ID，同一个包的片连续发出），每片复制一份、共同拿着原包，超过 255 片的丢掉。
  `send_datagram` 不等待，发送缓冲满时 quinn 丢最老的。
- **收：** 一个任务收所有 datagram，先确认会话还在（不认识的丢掉），按会话分给各通道的队列（64 个，满了丢），交出前按包长申请 `udp-buffer` 预算
  （申请不到就丢），数据复制成和载荷一样大的缓冲（不拿着整个 datagram）。来源地址解析不了、是超过 255 字节的域名（socks5 放不下）的丢掉。
  分片：重组状态在会话上，每个会话一次只拼一个包（包 ID 变了、来源不对就丢掉没拼完的，同参考实现），每片到了就申请预算（申请不到整个包丢掉），
  拼完转给整个包，一个包最多拼到 64 KiB；第一片到了 2 秒还没拼完就丢掉（定时清理，丢了最后一片的会话不会一直占着预算）。不分片的包不看分片序号。连接断了，所有通道的接收端报错。
- 参考实现的服务端收发 UDP 的缓冲是 4096 字节，更大的包它会丢；空包它也丢。这是它的限制，客户端不跟着限。

**内存：** 每条连接最多缓冲 `limits.quic-window` 的收到还没读走的数据（单个流四分之一），发送方向还没确认的数据同样多；收发 datagram 的队列各 256 KiB。
默认 16 MiB，受限环境（iOS NE）4 MiB：100ms RTT 下单连接约 300 Mbit/s、单个流约 80 Mbit/s 的窗口上限。不写 detour 时一个节点只有一条连接，这是最坏情况的内存；写了 detour 时每条还有流在用的路径各有一条连接，各占一份窗口。
（参考实现默认流 8 MiB、连接 20 MiB，不能照搬进 50 MB 的 NE。）

QUIC 的其他参数：空闲超时 30 秒，保活 10 秒；包从 1200 字节起，socket 设上"不分片"时探测路径 MTU，最多 1452（混淆时再减 8）；
不接受对方开的双向流，最多 8 个对方开的单向流。

**少回 ACK：** QUIC 默认每收两个包回一个 ACK，每个 ACK 是一个单独的包、一次系统调用，1 Gbit/s 下载时每秒四万多个。
服务器不支持 ACK_FREQUENCY 扩展（由发送方告诉接收方多久回一次），所以由客户端自己少回（fork 的 `TransportConfig::ack_decimation`）：
前 100 个包照常每两个回一个（对方慢启动时靠 ACK 涨窗口）；之后只要每个 RTT 至少收到 20 个包，就每 10 个回一个，
最多等 RTT 的四分之一（1 到 5 ms，不超过声明的 `max_ack_delay`）。只来了一个包时照常等 `max_ack_delay`；乱序、带 ECN-CE 的包照样立刻回，不拖慢对方发现丢包。
回环上 1 Gbit/s 下载，每 GB 的 CPU 时间少约 12%；八条流在 2.5 Gbit/s 档的吞吐从 1.6 涨到 2.1 Gbit/s。

"每个 RTT 至少 20 个包"是为了 Brutal：服务器用 Brutal 下发时窗口只有两倍的带宽时延积，也不补偿推迟的 ACK。
RTT 很短、速率不高时窗口只有几个包（同机、局域网上 RTT 0.2 ms、100 Mbit/s 时是四个），ACK 至少要等 1 ms 的定时器下限，比整个 RTT 还长，
服务器发完窗口就停下来等：同机实测从 97 掉到 17 Mbit/s。每个 RTT 至少 20 个包时，凑满 10 个包最多半个 RTT，窗口够用，
定时器只管一阵包的尾巴；包少的流本来 ACK 就不多，不抽稀也没什么损失。中间停了一个 RTT 以上就重新数。

---

## 6. socket：端口跳跃、混淆、换网

`transport/quic/socket.rs` 是 quinn 的 `AsyncUdpSocket`，quinn 只看到一个不变的对端地址（第一次连上的那个），收到的包都说是它发来的。

- **端口跳跃：** 连接上有一个任务，每隔 `hop-interval` 随机挑一个和现在不同的端口，建一个新的受保护 socket 连过去，之后从它发；
  上一个 socket 留着收在途的回包，再上一个关掉。建不了新 socket 就接着用现在的。服务器看到的是客户端换了地址（端口），QUIC 按连接迁移处理。
- **Salamander：** 每个包前面加 8 字节随机盐，内容异或 `BLAKE2b-256(密码 + 盐)` 的循环（BoringSSL 的 BLAKE2b）。
  密码先吸收进 BLAKE2b 的状态存着，每个包复制这个状态、再吸收盐；盐用 BoringSSL 的 `RAND_bytes`（线程本地的生成器，不进系统调用）。
  收包先收进 64 KiB 的线程缓冲，解开后再放进 quinn 的（quinn 的收包缓冲按 QUIC 包的大小，放不下多出来的盐）。
- **换网：** `Tunnel::reset` 时关掉连接、代次加一（之前开始建的连接建好了也丢掉），下一次用时重新解析、重建 socket、重新认证。
  不做 QUIC 的连接迁移：Tunnel 的约定是换网就结束所有转发中的连接。换网时正在建的连接立刻放弃（建连锁跟着释放，换网后的请求不用等旧网络上的握手超时）。
  hysteria2 节点登记成"有运行状态的出站"（`outbound::Runtime`），随换网 reset；停止时关掉所有连接（包括还在握手、认证的 Endpoint），
  等后台任务结束、Endpoint 把关闭发完（最多 1 秒）。
  实例被直接 drop（宿主可能还拿着 `Control`，也可能不在 tokio 运行时里）时同步地按停止处理：关掉连接、之后不再建，不让它一直保活。
- 收包时 `ConnectionRefused`（connect 过的 UDP socket 收到端口不可达，比如跳到的端口没开）只当作丢了一个包。
- 发包的系统调用包在 tokio 的 `try_io` 里，`WouldBlock` 时清掉可写状态，quinn 等 `poll_writable` 时才会真的等；别的发送错误当作丢包（QUIC 会重传）。

---

## 7. 不做的

- 分片发送时每片复制一份，原包留到最后一片发出（积压时数据占两份内存，预算只算一份）。
- FastOpen（不等 TCPResponse）、ECH、QUIC 的 Chrome 指纹、gecko 混淆、0-RTT、多条连接并发、`hop-interval` 的随机范围。
- hysteria2 入站。

---

## 8. 测试

- **单元：** varint、TCPRequest/Response（截断、超长）、UDPMessage（坏包）、分片与重组（乱序、重复、换包 ID、超大）、Salamander（BLAKE2b 向量；预先吸收密码的状态和逐包从头算的结果一致）、
  QPACK（RFC 7541 的 Huffman 向量、前缀整数、静态表引用、动态表引用报错）、加密后端（RFC 9001 附录 A）、Brutal（确认率、窗口、pacing 速率）、端口跳跃和混淆的 socket。
  fork 里：ACK 抽稀（下载时 ACK 少、慢的流不多回、乱序立刻回），窗口满时照样发纯 ACK，pacer 按控制器的速率放行（定时器晚到时也不慢）。
- **集成（tests/hysteria2.rs）：** 测试服务端是 quinn + rustls，认证、TCP 请求、UDP 消息都独立解析和编码（tests/common/hysteria2.rs）。
  多条 TCP 共用一条连接、只认证一次；服务器先说话；目标被拒（socks 回复 5）；密码错；UDP 小包、两个方向的分片、同一会话多个目标；服务器不支持 UDP；
  指纹对上、对不上（握手失败，不发密码）；不信任的证书；Salamander（前置中转解开混淆）；端口跳跃（中转在几个端口上转给同一个服务端，连接不断、只认证一次）；
  Brutal 的上传速率接近 `up`；服务器说 `auto` 时不限速；换网后重连、重新认证；关了写方向之后的回复照样收到；配置错误。
- **互通：** 用协议的参考实现编出的服务端（自签证书，回环）：TCP 5 MB 来回、目标被拒、UDP 1 到 4000 字节（含分片），密码错，Salamander + `up`（实测上行约等于 `up`），
  服务端 `ignoreClientBandwidth`（回 `auto`，客户端改用 BBR）。端口跳跃要服务器上的 DNAT，没在互通里测。
