# trojan 出站（TLS、WebSocket）

第一个正式的代理协议。配置分成协议、`tls`、`transport` 三块，字段名按本仓库的习惯（kebab-case、`server: host:port`、`server-resolver`）。

> TLS、传输层和 `detour` 后来拆成了和协议无关的几层（[layers.md](layers.md)）：**trojan 必须写 `tls`，并写明 `enabled`**（明文 trojan 写 `enabled: false`）；
> 可以只套 ws；可以经过别的出站。下面第 1 节的字段含义不变，第 2 节的分层以 layers.md 为准。
> 第一版推迟的 ECH、TLS 指纹、ws early data 后来在 [tls.md](tls.md) 里做了，证书 pin 是 `tls.certificate-sha256` / `tls.public-key-sha256`（tls.md 6.2）。

---

## 1. 配置

```yaml
outbounds:
  - tag: hk
    type: trojan
    server: edge.example.net:443   # host:port，IPv6 写成 [::1]:443
    server-resolver: local          # server 是域名时用哪个 DNS 解析，不写按分流表选（purpose=node，README 4.6）
    password: secret
    udp: true                      # 默认 true
    tls:                           # 必须写（layers.md 第 1 节）
      enabled: true                # 必须写；明文 trojan 写 false，别的 tls 字段都不写
      server-name: cert.example.org  # SNI 和证书校验用的名字，默认 server 的主机名
      alpn: [http/1.1]             # 默认：有 ws 时 [http/1.1]，没有时不发
      trusted-certificate: |       # 只信任这些（PEM）；和指纹、insecure 四选一，见 tls.md 6.2
        -----BEGIN CERTIFICATE-----
        ...
    transport:                     # 不写 = trojan 直接跑在（TLS 或裸的）流上
      type: ws
      path: /gateway?region=hk     # 默认 /
      host: cdn.example.org        # Host 头，默认 tls.server-name（开了 TLS 时），再默认 server 的主机名
      headers: { User-Agent: x }   # 其他请求头
```

| 字段 | 规则 | 理由 |
|---|---|---|
| `password` | 必填，非空，要写成字符串（不加引号的数字报错，错误里不带它的值：加载失败的错误会进日志）。build 时算好 key（SHA224 的十六进制），Debug、日志和错误里不出现 | 协议规定 |
| `udp` | 默认 `true`。`false` 时 `packet_targets` 直接返回 `Unsupported`，不占通道名额、不握手 | 原生格式按"协议能做就做"；以后转换其他格式的配置时，那边默认关的要显式写出 `false` |
| `tls.server-name` | 不写时：server 是域名就用它；是 IP 就按 IP 校验证书（IP SAN），不发 SNI（IP 不能放进 SNI） | CDN 节点常见写法是 `server` 写 IP、`sni` 写域名，必须能单独指定 |
| `tls.alpn` | 每项 1 到 255 字节，一共最多 1024 字节。有 ws 时默认 `[http/1.1]`，也只能写 `http/1.1`（写了 h2 在 build 时报错），对方选了别的协议握手失败，对方不选 ALPN 可以。没有 ws 时按写的发 | ws 的 Upgrade 只能在 HTTP/1.1 上做；两种都支持的 CDN 看到 h2 会选 h2 |
| `tls.trusted-certificate`、`tls.certificate-sha256`、`tls.public-key-sha256`、`tls.insecure` | 服务器身份四选一，见 [tls.md](tls.md) 6.2。`trusted-certificate` 是 PEM 文本（不是路径），可以有多张 | 自签节点用它的证书或指纹，不用关掉校验；测试也靠它 |
| `transport.type` | `ws` 或 `grpc`；下面几项是 ws 的，grpc 的见 [grpc.md](grpc.md) | httpupgrade 以后再加 |
| `transport.path` | 以 `/` 开头，可以带查询串，原样发出；不能有空格、控制字符、`#` | |
| `transport.host` | `Host` 头，可以带端口（`name:8443`、`[::1]:8443`）。不写时用 `tls.server-name`，没有就用 server 的主机名（IPv6 加方括号）；默认值不带端口（443 以外的端口也不加）| CDN 按 Host 分发；默认值要是用 `server` 的 `host:port`，写 IP 的节点会发错 |
| `transport.headers` | 按书写顺序发出。配置和运行时的 Debug、build 的错误只打印头的名字，路径的查询串打印成 `?…`（可能放了令牌）；头的值写成不加引号的数字时，报错不带值（同 `password`）。不能写 `Host`（用 `host`）、WebSocket 自己的头（`Upgrade`、`Connection`、`Sec-WebSocket-*`）和 `Content-Length`、`Transfer-Encoding`；名字要是 token，值不能有换行等控制字符 | 避免两种写法、写坏握手 |

**第一版不做：** ECH、TLS 指纹、证书 pin（这三样和 ws early data 后来都做了，见上面的提示）、客户端证书、TLS 0-RTT、ws early data（原生配置里路径的 `?ed=2048` 按普通查询串原样发出，以后从其他格式转换时要报"early data 不支持"，不能当成转换成功）、mux、trojan 入站。写了不认识的字段一律报错（`deny_unknown_fields`），所以声明了 ECH 的节点不会静默退化成普通 ClientHello。

---

## 2. 分层

```
Node(trojan) ─ server.rs: 连到节点（server-resolver → Happy Eyeballs，dial::Dialer）
             ─ transport/tls.rs: TLS 客户端（BoringSSL），叠在任意流上
             ─ transport/ws.rs:  WebSocket 客户端，叠在任意流上，二进制帧 ↔ 字节流
             ─ protocol/trojan.rs: 请求头、UDP 帧的编解码
```

| 位置 | 做什么 |
|---|---|
| `outbound/server.rs` | 从 socks 抽出来的"连到配置里的节点"：`ServerAddr`（IP，或域名 + `server-resolver` / 按分流表选出的服务器）、build 时的检查、`connect`。所有有服务器的节点共用；`detour` 换掉的是这里的 TCP（[layers.md](layers.md)） |
| `transport/tls.rs` | build 时建好 `SSL_CTX`（按信任方式和 ALPN），连接时 `connect(stream)`。健康检查的 https 也用它，见 [tls.md](tls.md) |
| `transport/ws.rs` | 自己写的最小客户端（见 3.2） |
| `protocol/trojan.rs` | 只编解码，不碰网络 |
| `outbound/framed.rs` | 流上的 UDP 通道（3.3），和 vless 共用 |
| `outbound/trojan.rs` | `Kind::Trojan`：串起上面几层，实现 `connect`、`connect_packet`、`packet_targets` |

依赖：

| 选择 | 理由 | 没选的 |
|---|---|---|
| **BoringSSL**（boring / tokio-boring 5.6） | 第一版用的是 rustls + aws-lc-rs；为了 ECH 和 `client-fingerprint` 换成了 BoringSSL（rustls 的 ClientHello 定制不了），理由和实测见 [tls.md](tls.md) 第 1 节 | rustls：做不了指纹 |
| **webpki-root-certs**（内置 Mozilla 根证书，完整 DER） | 五个平台一样，Android 不用接 JNI；节点和测试站基本都是公共 CA | 系统根：跟随系统信任（企业 CA），要各平台的宿主配合。需要时再加，用户可以先用 `trusted-certificate` |
| **自己写 WebSocket** | 见 3.2 | tokio-tungstenite：按消息收发，默认每连接预分配 128 KiB 读缓冲（iOS 768 个 UDP 通道就是 96 MiB 的名义容量），还要再包一层才能当流用 |
| sha2（SHA224）、sha1 + base64（ws 握手）；掩码用 BoringSSL 的 `RAND_bytes` | 都很小；BoringSSL 本来就链进来了 | |
| rcgen（只在测试里） | 测试时现签证书，不用维护过期的固定证书 | |

---

## 3. 行为

### 3.1 TCP

`connect` 依次：连到节点 → TLS 握手 → ws 握手（有的话）→ 写 trojan 请求头（`CMD=1`，目标原样，域名由远端解析）并 flush，然后返回流。

- **请求头不等第一段数据。** 服务器先说话的协议（SSH、SMTP）客户端一直不写，头就发不出去。代价是请求头单独成一个 TLS 记录（也可以等第一次写时合并，再用 300ms 计时器兜底）。开了 ws early data 时请求头和第一段数据一起进 Upgrade 请求（[tls.md](tls.md) 第 4 节）。
- trojan 没有成功应答：`connect` 成功只说明连上了节点、握完了手。密码错误、目标连不上要到读写时才发现（服务器关连接或者回落到网站）。健康检查读状态行，能发现这种情况。
- 整个过程在 Tunnel 的 10 秒拨号时限里。

**半关闭。** 转发（`tunnel/relay.rs`，语义同 `copy_bidirectional`）一个方向读到 EOF 时会 shutdown 另一端的写方向，然后继续转发另一个方向。

| 传输 | `poll_shutdown` |
|---|---|
| 只有 TLS | 发 close_notify，关 TCP 的写方向。服务器读到 EOF，另一个方向照常 |
| ws | **关掉整个连接。** ws 没有半关闭：把已经写的发完，发状态码 1000 的 close 帧，关底层的写方向；之后读交出已经到了的数据，读到要等时是 EOF，不等对方回 close。收到对方的 close 时，回的 close 发出去以后才交出 EOF连接 drop 时直接断开底层 |

只有 TLS 时，两个方向分别关闭是 TLS 1.3 的语义；TLS 1.2 的对端收到 close_notify 后可能丢掉还没发的数据。

三种情况分开看：

| 事件 | 结果 |
|---|---|
| 本地应用关了写方向（发 FIN） | 纯 TLS：已经写的 flush 出去，远端看到 EOF，下行继续转发。ws：整个连接关掉，下行不再转发 |
| 远端应用要等 EOF 才回复（ws 时） | 收不到回复：本地关写方向时整个连接就关了，和另一个独立实现的客户端一样。以前 ws 只 flush、不发 close，下行再等 120 秒空闲：要等客户端先关的服务（客户端关了、服务器还开着 keep-alive，很常见）每条连接都占着 `tcp-connections` 名额两分钟，短连接一多名额就耗尽，新连接全被拒。现在的代价只落在"关了写方向之后才回复"的少数服务上（`nc -N` 一类） |
| 收到对端的 close 帧 | 读到 EOF，回一个同样状态码的 close 并 flush，之后写都报错（`BrokenPipe`）。close 的载荷要合法（状态码只能是能出现在线上的那些，原因是 UTF-8），否则是协议错误。回的 close 发出去、flush 完才交出 EOF：先交 EOF 的话转发方不再读这个方向，本地客户端又不写也不关时，就再没人推进它，回的 close 一直留在缓冲里。底层写端出错时不等，直接交出 EOF。本地客户端这时如果既不写也不关，转发的上行等在客户端的读上，两个方向连续 60 秒没有数据就结束整条连接（direct 出站的远端 FIN 也一样，`tunnel/relay.rs` 的 `HALF_CLOSE_IDLE`，architecture.md 第 7 节） |

### 3.2 WebSocket

自己写，只做代理要用的：

- 握手：`GET path HTTP/1.1`，`Host`、`Upgrade`、`Connection`、`Sec-WebSocket-Key`、`Sec-WebSocket-Version: 13` 加配置的头；检查 101、`Upgrade: websocket`、`Sec-WebSocket-Accept`。响应头后面多读的字节留给之后的读。
- 握手校验（RFC 6455 4.1）：`HTTP/1.1 101`、`Upgrade: websocket`、`Connection` 里有 `Upgrade`、只有一个 `Sec-WebSocket-Accept` 且对得上；服务器选了扩展或子协议（我们没提）就失败。响应头最长 8 KiB。
- 读：二进制帧和它的续帧的载荷按顺序交出，不按消息聚合；读缓冲 1 KiB，只放帧头和控制帧，载荷直接读进调用方的缓冲。分片的顺序要对（孤立的续帧、分片中间开始新消息都是错误），控制帧可以插在分片中间。文本帧、服务器加了掩码的帧、扩展位、长度最高位是 1 的帧都是协议错误。ping 回 pong（只回最新的），收到 close 见 3.1；帧之间底层 EOF 当成 EOF（有的服务器不发 close 直接断），半个帧头、半个控制帧、帧中间、分片消息中间 EOF 都是 `UnexpectedEof`。这只管底层交上来的 EOF：wss 时服务器连 TLS 的 close_notify 也不发就断开，TLS 层先报 `UnexpectedEof`（截断，[tls.md](tls.md)），ws 原样往上报。
- 写：写进来的数据编成加掩码的二进制帧放进写缓冲就返回字节数。帧按满帧切：载荷 16376 字节，加 8 字节帧头正好是一条 TLS 记录（16 KiB）；不满一帧的尾巴先不封口，后面的写把它补满，flush、shutdown 时才封口。这样大量传输时帧和记录一一对齐：转发每次写 64 KiB（移动端 16 KiB）不再多出一个 32 字节（8 字节）的小帧、一条小记录，桌面上也少一次写底层；交互式的小写入在 flush 时发出（转发方读到要等时就 flush；读出错时也先 flush 再报错，客户端发完最后一段马上 RST 时这一段不丢），不会被拖延。写缓冲最多攒四个满帧（底层是 TLS 时正好是写合并一次发出去的四条记录），封好的帧在下一次写之前、或者 flush 时发出去，发完才接新的：同一条流继续被驱动时，接受过的字节不会重复编码。之后底层写失败由下一次 write / flush 报告（不在已经接受了数据的那次返回错误，免得调用方重试时发两遍），读的时候顺带发 pong、close 出的错也记下来一样报。连接被取消或者底层出错时，线上可能留下半个帧，这条流就不能再用了。复制和加掩码一遍做完；写缓冲大量传输期间一直复用，flush 发完后超过 4 KiB 的还掉，下一批一次分配到位，不逐帧翻倍。
- 控制帧（pong、close）排在已经接受的数据后面：有没封口的帧时先把它封上，一起发出去。编进写缓冲后，发完还要 flush 底层：TLS 这类有缓冲的流不 flush 就不会发出去，对方在等 pong 时会一直等。读的时候也推进它们，应用不写也能发出去。
- 掩码和握手的 nonce 用 BoringSSL 的 `RAND_bytes`（RFC 6455 5.3、10.3 要求掩码不可预测）：每个线程一个用系统熵播种、定期重播的 CTR-DRBG，平时不进系统调用（直接取系统随机数时每 8 帧一次 `getentropy`）。一次取 32 字节用完再取，取不到就报错。
- 读写共用内部状态，一条流只能在一个任务里用（`copy_bidirectional`、UDP 通道的收包任务都是这样），不能拆给两个任务。

比 tungstenite 省的是：不按消息聚合（大消息不会整个放进内存），没有每连接的大块预分配，不用再包一层适配成流。

### 3.3 UDP

一个报文通道（`Packet`）= 一条 trojan 连接（`CMD=3`）。共用方式不变：按（来源，实际节点）共用，`override` / fake-ip 的 flow 独占（architecture.md 第 1 节）。trojan 的帧本来就带地址，一条连接能发往多个目标；回包按帧里的地址交回来源（本地 EIF），远端实际的映射、过滤行为看服务器。

| 问题 | 做法 |
|---|---|
| 请求头里的地址 | 建通道那个 flow 的目标（`Node::connect_packet` 多一个参数）。服务器按每个帧的地址发，但有的实现会看头里的地址，写 `0.0.0.0:0` 不保险 |
| 帧 | `地址 Length(2) CRLF 数据`，一个 `send_to` 一个帧，超过 65535 字节的包丢掉（不拆成多个帧：拆开就不是一个包了） |
| 不等待的发送 | 发送端只有一个有界队列（64 个包）的发送端，`send_to` 加上帧头放进队列就返回，满了丢这个包、返回 `WouldBlock`。个数要接得住一阵突发：映射的任务一口气处理完一批包，才轮到收包任务去写 |
| 预算 | 排队的包要算 `udp-buffer`。`Held`（数据 + 预算）在 `budget.rs`，`PacketSend::send_to` 按值接收它：direct、socks 发完就还，trojan 连同预算一起放进队列，写完才还。不在 send_to 里再申请一次：预算紧时第二次申请可能一直失败。客户端发来的包在复制时数据前面留出 64 字节的空位（`dial::HEADROOM`），trojan 的帧头、socks5 的 UDP 包头都原地加在前面（`Held::prepend`），数据不再复制，通道也不用留一块拼包的大缓冲。64 字节够放 IP 和 56 字节以内的域名目标（fake-ip 还原出的域名很常见），更长的域名挪一次数据；不预留到最长的 263 字节：空位不算预算，队列满时加起来不少。预算管到包被 TLS / ws 层接受为止，之后积压在它们的缓冲里算连接的成本（architecture.md 第 7 节） |
| 谁来写 | **不另起写任务。** 接收端拥有整条流，`ready()` 同时推进"把队列里的帧写进流"和"读帧"（见下面的三条约定）。映射的收包任务在 `ready()` 和最多 32 次 `try_recv` 之间循环，写也就一直有人推进。写失败时 `ready()` 返回错误 → 映射删掉通道，即使对方一个字节都没回。不用登记任务、不用 abort，两端 drop 时一切跟着结束。队列里排着好几个帧时拼成一块（最多 16 KiB 减 8 字节：一条 TLS 记录装得下，套 ws 时加上帧头也装得下）一次写进流：TLS 每次写封一条记录、马上发出，一帧一写就是一个包一条记录、一次系统调用。只有一个帧时直接写它，不复制、不为凑批等待。拼进去的帧的预算等这一块写完才还；底层写满时也照样 flush 已经写进去的 |
| 读一半的帧 | 存在接收端上，帧头只解析一次（`decode_udp_head`）。知道长度后，数据大的（超过 2 KiB）先向 `udp-buffer` 申请额度再收；申请不到就边读边扔掉这个帧（记一次 `udp_buffer_rejects`，`dial::Budget` 把额度和拒绝计数放在一起），下一帧照样对齐。`try_recv` 把整个帧拷进线程共用的收包缓冲、交出去之前就还回额度，映射交给会话时再按回包申请（同一份额度不会同时占两次）。收完大的帧，读缓冲缩回 4 KiB。2 KiB 以下的帧不申请，每个通道最多多占这么多（768 个通道约 1.5 MiB）。读缓冲按游标处理：交出一个帧不挪后面的字节，处理完了从头用，要再读时才把剩下的半个帧挪到前面 |

单任务成立要守住三条（codex 审查时提的）：

1. **队列能单独叫醒收包任务。** 没有在写的帧时用 `poll_recv` 登记唤醒，再和底层读一起等：对方在等第一个包、本地刚把包放进队列，两边都不会有可读事件。
2. **读和写各自推进。** 底层写满（`Pending`）时同一次 poll 照样读：两边发送缓冲都满时，收包还要继续，对方才腾得出地方。反过来，每次 `ready()` 先写再读，持续下行时上行也能发出去。每次最多写 32 个帧（扔掉的帧也最多 32 个），到了就先唤醒自己再让出。只有完整的帧到了 `ready()` 才返回，只有写有进展时不报"有包"。
3. **进度只存一份。** 正在写的包和写到哪、要不要 flush、读了一半的帧、要扔掉多少字节都在接收端上，`ready()` 被取消后下一次从这里接着来。

测试（`outbound/framed.rs`）对应这三条：对方不说话时只靠入队叫醒、写堵住时照样收包、持续下行时上行包能发出、每到一个字节取消一次 `ready()` 正好收到一次。
| 出错 | 帧格式不对、帧中间 EOF：通道坏了。整条流 EOF：通道关闭。都走 `ready()` / `try_recv` 的错误，映射删通道、下一个包重建 |
| 代价 | 每个通道一次 TCP + TLS（+ ws）握手、一条连接、TLS 库的缓冲（几十 KiB），还有 TCP 的队头阻塞。iOS 上能放多少要真机测，必要时调小 `udp-channels` |

### 3.4 健康检查的 https

`health::TestUrl` 记下 scheme（进 `Eq`/`Hash`，同一主机端口的 http 和 https 是两个测试），默认端口按 scheme（Host 头里省略默认端口）。https 时在节点给的流上再做一次 TLS（内置根证书，外层验证节点，内层验证测试站），ALPN `http/1.1`；写完请求后 flush（TLS、ws 不 flush 可能一直不发，两边都在等到超时）。其余（HEAD、读状态行、总超时）不变。默认测试地址不改（还是 http，不改已有分组的延迟基线），用户写 https 就能用。

---

## 4. 测试

`cargo test` 里起本机的 TLS + ws 服务端（`tests/common/trojan.rs`：rcgen 现签证书，通过 `tls.trusted-certificate` 信任它；ws 用 tungstenite），服务端自己解析 trojan 字节，**握手和帧也用独立的实现**（不和客户端共用常量和编码，免得错到一起还是绿的：最初写错的 ws GUID 就是靠 tungstenite 发现的；`ws.rs` 里另有 RFC 6455 1.3 的固定向量）。经过真实的配置、socks 入站、Tunnel、映射：

| 场景 | 看什么 |
|---|---|
| TCP | 请求头（key、目标）、SNI、Host、路径；服务器先说话；双向大数据；没有 ws 的纯 TLS |
| UDP | 同一来源发往 A、B 只有一条连接，请求头和帧的目标对；陌生地址 C 的回包也交给来源（EIF）；另一个来源另一条连接；空包、8000 字节的包（走申请额度的路径；macOS 默认的 UDP 上限是 9216 字节，65535 的边界在单元测试里测）；`udp: false` 不建连接 |
| 取消、调度 | 见 3.3 的三条约定 |
| 失败 | 证书不对；Upgrade 被拒、Accept 不对；ws 帧中间断开、协议错误；收到 close 后写报错；trojan 帧中间断开、写失败让通道报错；预算不够时扔掉大帧、下一帧对齐 |

还没有的：https 健康检查经过 trojan 的端到端测试（内层测试站要用内置根证书信任，本机测不了，需要时加一个测试用的注入口）。

互操作测试（手动，不进 `cargo test`）：用一个独立实现的 trojan 服务端（trojan + ws + tls、纯 trojan + tls 两个入站）做对端，scepter 的 socks 入站接 trojan 出站，经过它们下载 20 MB 文件、TCP echo 双向 20 MB（校验内容），UDP 发 0、1、1200、8000、9000 字节的包。2026-11-30 在 macOS 本机全部通过（TCP 约 500–750 MB/s）。
