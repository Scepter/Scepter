# TLS：BoringSSL、ECH、指纹；ws early data

trojan 第一版（[trojan.md](trojan.md)）推迟的三件事：ECH、客户端指纹（`client-fingerprint`）、ws early data。
前两件决定了 TLS 库，所以先讲 TLS 栈。所有场景共用的字段约定见第 6 节。

---

## 1. TLS 栈：客户端全部换成 BoringSSL

| 方案 | 结论 |
|---|---|
| **BoringSSL（boring / tokio-boring 5.6）** | **选它。** 代理节点的 TLS、健康检查的 https 都用它，只有一套 |
| rustls 做 ECH、不做指纹 | rustls 能配证书压缩和部分套件偏好，但没法完整复现一个浏览器的 ClientHello（扩展顺序、GREASE 等），做不了指纹 |
| 两个栈并存（有指纹才用 BoringSSL） | 同一个节点改一个字段，验证、会话、ECH 的错误路径就整个换掉；NE 背两份体积 |

实测（2026-11-30，本机）：

| 项目 | 结果 |
|---|---|
| 能否编进 iOS | boring 5.6.1 编 `aarch64-apple-ios` 约 35 秒，cmake 自动（要用 Xcode 的 clang，见 memory） |
| 体积 | 最小 TLS 客户端（macOS release strip）：BoringSSL 2.0 MB，rustls + aws-lc + webpki-roots 3.3 MB。最终以 NE 的 Mach-O 为准 |
| Windows | boring-sys 在 Windows 主机上编 Windows 时强制 `OPENSSL_NO_ASM`。16 KiB 记录单核加密：AES-128-GCM 带汇编 10526 MB/s，不带 195 MB/s（慢约 54 倍）；ChaCha20 2252 / 808 MB/s。发布时用带汇编（nasm）预先编好的 BoringSSL，经 `BORING_BSSL_PATH` 链接，验收时确认汇编生效；本地开发可以用不带汇编的 |

**阶段 1 的实测**：NE（Release、无签名）7.30 MB（rustls + aws-lc 时 8.4 MB；五个阶段都做完后 7.87 MB）；本机和一个独立实现的服务端（trojan + ws + tls、纯 tls）互通，TCP 双向 20 MB、UDP 0 到 9000 字节都对。iOS 上要注意两点：BoringSSL 是 C++ 写的，NE 要链 `-lc++`（`apple/project.yml`）；C/C++ 要按 App 的最低系统版本编（`apple/build-rust.sh` 设 `IPHONEOS_DEPLOYMENT_TARGET=17.0`），不然默认按 SDK 的版本，在旧系统上可能用到不存在的函数。

rustls 只留在 dev-dependencies 里给测试的服务端用（tokio-rustls 的服务端）。ECH 的测试服务端用 BoringSSL（`SslEchKeys`）。

### 1.1 证书校验

| 信任方式 | 做法 |
|---|---|
| 默认（内置根证书） | `webpki-root-certs` 的完整 DER（BoringSSL 的 `X509Store` 要完整证书，`webpki-roots` 只有 trust anchor）。进程里解析一次，所有设置共用一份不可变的 store（clone 只加引用计数）。带额外域名约束（`name_constraints`）的根 BoringSSL 执行不了，**排除掉**，不能悄悄扩大信任；按 DER 的 SHA-256 认，现在只有一个（TÜBİTAK，限 `.tr`），只链到它的站点因此连不上。测试和 `webpki-roots` 对账，升级根证书时出现新的约束会失败 |
| `tls.trusted-certificate` | 只信任这些。两种证书：CA 证书（v3 的看 basicConstraints 的 `CA:TRUE`；老式 v1 的要真的验过自签名，BoringSSL 只看名字）进证书库；自签的服务器证书（自签节点直接给它自己的证书）**不进**证书库，只在 BoringSSL 构建出的链只有它自己（对端多发的证书不算进链）、和它逐字节相同、错误恰好是"零深度自签"或者"找不到签发者"（带 keyUsage 而没有 keyCertSign 的自签证书，BoringSSL 认不出是自签的）时放行（主机名、有效期照常检查，还要能用作服务器证书）：放进证书库的话，由它签出来的别的证书也会被信。别人签的服务器证书在加载时报错 |
| 不用系统的根 | 从空白的 `SSL_CTX` 建（不用 `SslConnector::builder`：它会 `set_default_verify_paths`） |
| TLS 版本和套件 | 1.2 和 1.3。`client-fingerprint: default`：TLS 1.2 只用 ECDHE + AEAD（和之前 rustls 的默认一样，BoringSSL 默认的更宽）。`chrome`：照 Chrome，TLS 1.2 还允许 CBC 和静态 RSA 密钥交换的几个，服务器可能选它们——选指纹会改变这一项安全属性 |
| 握手签名 | `default`：显式设成和 rustls 一样的集合（ECDSA P-256/384/521、Ed25519、RSA-PSS、RSA PKCS#1 SHA-256/384/512），BoringSSL 默认有 RSA+SHA1、没有 Ed25519 和 P-521。`chrome`：Chrome 的集合（加 ML-DSA，没有 Ed25519、P-521） |
| 证书链的策略 | 验证回调里查（BoringSSL 的证书验证本身不管）：RSA 公钥要 2048 到 8192 位，链上每张都算，包括信任锚（下级是用它的公钥验的）；用 SHA-1 签的证书不认（信任锚自己的自签名除外）。不通过时设 `APPLICATION_VERIFICATION` 错误，日志里记原因 |
| 自定义 CA 是中间证书 | `trusted-certificate` 的证书库开 `PARTIAL_CHAIN`：链到给的 CA 就停，不要求到自签的根（rustls 时就是这样）。内置根不开 |
| 截断 | 读到底层 EOF 时，收到过 close_notify 才算正常结束，否则 `UnexpectedEof`（BoringSSL 把它也当正常结束，rustls 不会），`TlsStream` 包了一层 |
| 名字的写法 | 和 rustls 的 `ServerName` 一样检查（用 rustls-pki-types，只是个类型库）：可以带末尾的点（SNI 里去掉），IPv6 不加方括号 |
| 握手错误 | 底层 I/O 错误（reset、超时）保留原来的类别，协议和证书错误是 `InvalidData`，证书错误带上原因 |
| 兼容性变化 | CA 和叶子证书主体名字一样（rcgen 默认生成的就是）的证书链，BoringSSL 会把叶子当成自签的，连不上 |
| `tls.insecure` | 不验证书链和名字。**不能和 ECH 一起写**：ECH 被拒时要靠验证外层证书（`public_name`）才能信服务器给的新配置 |
| `tls.certificate-sha256`、`tls.public-key-sha256` | 只按指纹认（6.2 节）：自定义验证回调（`SSL_CTX_set_custom_verify`）替换掉整个 X.509 验证，上面几行（证书库、链的策略、自签证书的比对、名字）都不经过 |
| 名字 | 域名：校验 SAN、发 SNI；IP：校验 IP SAN、不发 SNI。在每条连接的 `SSL` 上设 `NO_PARTIAL_WILDCARDS \| NEVER_CHECK_SUBJECT`：BoringSSL 默认在证书没有 SAN 时退回去比 CN，rustls 不会，不设的话换库后会接受以前拒绝的证书。测试覆盖只有 CN、SAN 不对、IP 只在 CN 里、通配符不配裸域名 |

系统根（企业 CA）以后再说：Apple 要接 `SecTrust`，Android 要宿主配合。

### 1.2 设置怎么共用

build 时为每个节点建好不可变的 `SslContext`（`SSL_CTX`），每条连接 `Ssl::new(&ctx)` 建一个 `SSL`，再在它上面设 SNI 和名字校验。健康检查的 https 整个进程一份。

**TLS 会话恢复第一版不做**（rustls 时代默认有），这是一个行为变化：TLS 1.3（没有 HRR、不用 0-RTT）的完整握手也是 1-RTT，恢复只省 CPU 和证书的字节；但只支持 TLS 1.2 的节点每次重连多一个来回。要做时按（节点、地址、验证方式、ALPN、指纹、ECH）隔开缓存，`insecure` 的会话不能流进验证过的连接。TLS 0-RTT 不做。

---

## 2. 指纹（`tls.client-fingerprint`）

| 值 | 含义 |
|---|---|
| `default`（默认） | BoringSSL 自己的 ClientHello |
| `chrome` | 照着 Chrome 158.0.8127.88（macOS）打开 `wss://` 时实际发出的 ClientHello 配（样本 `src/transport/testdata/chrome158-wss.bin`） |

**已实现**（`transport/tls.rs` 的 `chrome` 模块）。抓样本的方法：本机起一个只读第一个 TLS 记录的监听，用无头 Chrome（全新的临时配置目录）和 `--host-resolver-rules` 把测试域名指过去，打开一个建 `wss://` 连接的页面。Chrome 用的就是 BoringSSL，所以扩展的内容、GREASE、随机排序都由 BoringSSL 生成，我们只配 Chrome 自己设的那些：

| 项 | 设置 |
|---|---|
| 密码套件 | Chrome 的 TLS 1.2 顺序（含 CBC 和 RSA 密钥交换的几个，Chrome 也发）；TLS 1.3 的三个 BoringSSL 自己放最前 |
| supported_groups / key_share | `X25519MLKEM768:X25519:P-256:P-384`，key share 发前两个（`SSL_set1_client_key_shares`） |
| 签名算法 | Chrome 的顺序，含 ML-DSA-44/65/87，没有 Ed25519、P-521（和 `default` 的不同，那是照 rustls 的） |
| 其他扩展 | GREASE、扩展随机排序、OCSP、SCT、brotli 证书压缩、ECH GREASE（配了 ECH 就是真的）、Trust Anchor IDs（`0xca34`，Chrome 158 根证书库的 ID，原样照抄；只在用内置根证书时发：支持它的服务器按它挑证书链，自定义 CA、自签证书时 Chrome 的 ID 对不上我们信任的东西） |
| brotli 解压 | 只解压（`brotli-decompressor` 的严格模式，不认非标准的 large-window）。输出长度 BoringSSL 先限住（最多 100 KiB，多了少了都报错）；解压器自己的工作内存（环形缓冲按流里声明的窗口分配，最大 16 MiB）用一个有总量的分配器限在 1 MiB，超了解压失败、握手失败 |

测试（`fingerprint_tests`）和样本逐项比：legacy session id 长度、密码套件、组、key share（组和长度）、签名算法、ALPN、版本、证书压缩、PSK 模式、点格式、status_request、trust anchor ids、扩展集合；GREASE 的取值归一化，但要一头一尾各一个。扩展顺序每次都要不一样。ECH GREASE 的长度 BoringSSL 每次随机（载荷 32 × 4..=7 字节加 16 字节标签），Chrome 的样本和我们的都在这个范围里。另有一个测试让服务器用 brotli 压缩证书，确认解压的路径走到了、协商出了 X25519MLKEM768。每个配置项都做过变异检查（去掉它，对比测试就失败）。和一个独立实现的服务端（用 Go 标准库的 TLS）的 ws、纯 TLS 入站互通。

**差异和范围**：承诺的是**第一个冷 ClientHello**，而且只承诺 ws（ALPN 只有 http/1.1）时和 Chrome 的 wss 一样。之后的时序不一样：Chrome 开了 TLS 1.2 的 False Start（收到服务器的 Finished 之前就写数据），我们握完手才写，为了像而提前发 trojan 数据会改变连接的语义，不做。密码套件的顺序固定成这台 Mac（有 AES 硬件）上 Chrome 的：没有 AES 硬件的机器上，Chrome 会把 ChaCha20 提前，TLS 1.3 部分 BoringSSL 也会按本机硬件调整，那时和当地的 Chrome 不完全一样。ML-DSA 的验签有测试（服务器用 ML-DSA-65 证书签 TLS 1.3 握手）。纯 TLS 的 trojan 不发 ALPN（除非写了 `alpn`），而 Chrome 总会发，打开普通网页时还有 h2 和 ALPS（`17613`），这些不模仿：只有 grpc 传输层说 h2，ALPS 要给出 h2 的 SETTINGS。冷握手（不做会话恢复）。Chrome 升级后样本要跟着更新。

字段叫 `client-fingerprint`：光写 `fingerprint` 容易和服务器证书的指纹（`certificate-sha256`）混淆。不叫 `client-hello`：`chrome` 改变的不只是 ClientHello（还有 TLS 1.2 的套件、接受的签名算法）。

`chrome` 要配的（参考 Chromium 的 `ssl_client_socket_impl.cc`）：GREASE、扩展随机排序（permute）、ECH GREASE（没开 ECH 时）、OCSP / SCT 请求、TLS 1.2 密码套件顺序、签名算法、supported groups 和实际发出的 key share（含 `X25519MLKEM768`）、brotli 证书压缩（注册**真能解压**的算法，限制解压后的长度）。

- ALPN 由传输层决定：ws 只发 `http/1.1`（Chrome 这时也不发 ALPS）。所以 `chrome` 承诺的是"这个传输下 Chrome 会发的 ClientHello"。
- `firefox`、`safari`、`ios`、`random` 第一版不做：它们不用 BoringSSL，换几个列表模仿不像。写了不认识的值 build 报错。

---

## 3. ECH（`tls.ech`）

```yaml
tls:
  enabled: true
  server-name: origin.example.net
  ech:
    enabled: true
    # config: <base64>         # 写死的 ECHConfigList；和下面两项不能同时写
    # query-name: x            # 查谁的 HTTPS 记录，默认 server-name
    # resolver: local          # 用哪个 DNS 服务器查，默认写出来的 server-resolver，都没写按分流表选
```

### 3.1 配置从哪来

| 来源 | 做法 |
|---|---|
| `config` | 标准 base64 的完整 ECHConfigList（含 2 字节总长度）。build 时先限长度（8 KiB）再解码，再让 BoringSSL 实际解析一遍（`set_ech_config_list`）：外形对、内容坏的在加载时就报出来 |
| DNS | 查 `query-name`（默认 `tls.server-name`）的 HTTPS 记录（类型 65），取 ServiceMode 记录的 SvcParam 5（ech）。用 `resolver` 指定的 DNS 服务器问，没写时用节点写出来的 `server-resolver`（server 写 IP 时也一样）；两个都没写就按分流表选（域名是要查的名字，`purpose=node`，见 README 4.6），不沿用按节点地址选出的那台——两个名字可能命中不同的规则。`query-name` 只决定查谁，不能代替内层的 `server-name`：严格 ECH 要求 `server-name`（或 server）是域名。build 时检查它的写法（标签 1 到 63 字节、字母数字连字符下划线、不以连字符开头结尾，`_8443._https.example.com` 这种服务名可以，最多一个末尾的点） |

DNS 查询在 `Dns` 里加 `lookup_ech(server, name)`：复用 `Server::exchange`、`dns-inflight`、超时和在途合并；查询带 EDNS（1232 字节）。应答：

- 校验 ID、问题、opcode；读附加部分 OPT 里的扩展错误码（BADVERS 的低 4 位是 0，只看低 4 位会当成成功）；NXDOMAIN 只走"没有记录"。跟着应答里的 CNAME 走（最多 16 跳，完全一样的重复当一条）。链更长、绕成环、同一个名字有两个指向不同的 CNAME 时报错，但这是服务器的回答，不是坏包：UDP 上马上失败，不丢掉它接着等到超时；连接照样还回池里。这套规则和 A / AAAA 的解析共用（`dns/message.rs` 的 `chain`）。
- 同一个名字有 AliasMode（优先级 0）的记录：整组不用，报错（第一版不跟别名；RFC 9460 要求这时忽略 ServiceMode）。
- ServiceMode 的记录要和要连的端点相容才用：目标名是 `.` 或者就是这个名字（写成自己的完整名字也算）；带了 port 要等于节点端口（不带不管，按裸名字查）；mandatory 严格升序、不含 0、每个 key 都在这条记录里、都是我们认识的；ALPN：记录支持 `alpn` 里的，加上默认的 http/1.1（除非 `no-default-alpn`，它必须为空且有 `alpn`），去掉 h3（我们走 TCP），要和节点 TLS 实际发的 ALPN 对上（ws 是 http/1.1；节点不发 ALPN 时剩下的不空就行）；ipv4hint / ipv6hint 不用但长度要对；ech 的外形对、不超过 4 KiB。SvcParam 的格式（升序、长度）、目标名超长不对是协议错误。
- 应答本地最长 4 KiB（查询里声明 1232，收包缓冲能收 64 KiB），超了报错。OPT 最多一个、名字是根、数据和选项的边界都要完整。
- 每条记录的 ech 和它自己的端点绑定，不把几条拼起来。能用的按 `SvcPriority`（数值小的在前）**全部**返回，出站挑第一个 BoringSSL 认的：坏的那条不会卡住后面能用的。HPKE 参数不支持的（握手时才知道）第一版不换下一条。
- 写进缓存之前先让 BoringSSL 解析一遍候选，坏的去掉；全坏了就按"没有"缓存（最长 60 秒），不按正结果存一天。
- 缓存（`dns/ech.rs`，和 A / AAAA 的分开）：键是（DNS 服务器、名字、端口、节点发的 ALPN）；按 TTL（CNAME 链和记录里最小的），TTL 0 只用这一次，最长 1 天；没有能用的配置负缓存，最长 60 秒；超时、SERVFAIL、截断不缓存；最多 256 条。换网后全部作废，换网前发出的查询回来也不写（代次在同一把锁里核对）。
- 连节点和查 ECH 配置同时进行，两个都好了才握手。
- 应答被截断（TC）：不读半截的 key、不负缓存，和 A / AAAA 一样走通用的 `send`：UDP 上游截断后用 TCP 重查（[dns-transport.md](dns-transport.md)）；`tcp://`、`tls://`、`https://` 上游直接用。

### 3.2 严格：要么真用上 ECH，要么失败

`enabled: true` 就是"必须协商成真正的 ECH"。拿不到配置、配置坏了、只有不支持的 HPKE 参数、外层证书不对、服务器不用 ECH，都让连接失败，**不退回普通 TLS**。

- 发出第一个 ClientHello 之前就要拦住：`set_ech_config_list` 对"格式对、但没一个能用"的列表也会成功，之后发出的是带明文 SNI 的普通 Hello。所以每个要 ECH 的 `SSL` 都设 `SSL_set_reject_unusable_ech_config(ssl, 1)`（boring 的安全绑定里没有，`transport/tls.rs` 里包一个很小的 boring-sys 调用）。
- 握手成功后再确认 `ech_accepted()`。
- 明文 UDP 的 DNS 能看到查询名，能篡改 DNS 的人也能换掉 ECH 公钥：要防这一步，就写死 `config`，或者以后用加密的 DNS。

### 3.3 被拒绝时：同一次连接里换配置重试一次

1. 接受时：用内层的 `server-name` 验证书。被拒时：BoringSSL 用配置里外层的 `public_name` 验证书（自带的验证会自动换名字；自定义验证要看 `get_ech_name_override`）。外层验证通过只说明可以信它给的新配置，这条连接不能再用。
2. 只有**验证过的** `SSL_R_ECH_REJECTED`（按错误栈里的原因码认，`code() == SSL` 只是大类；证书验证失败、收到 alert 都不算）才取 `get_ech_retry_configs()`，新配置为空就不重试。关掉旧连接，用新配置重连**刚才连上的那个完整 `SocketAddr`**（IP、端口、IPv6 scope；经同一个节点的 `Dialer`，不重新解析：新解析出的 IP 可能是另一套配置），在同一个时限内重试一次。第一条连接上不发 ws / trojan 的任何字节。
   接口：`transport/tls.rs` 一次只握一条已经连上的流，返回结构化的错误（`Retry(新配置)` / `Fatal`）；重拨由 `Stack::open`（`outbound/stack.rs`，[layers.md](layers.md) 第 2 节）做（`Server::redial` 按地址重拨）；ws 的延迟状态归 ws。
3. 第二次还被拒、新配置不能用、外层证书不对、别的 TLS 错误：这次连接失败。
4. 新配置只用于这次重试，不写回缓存（DNS 的按 TTL 过期；写死的以配置为准）。以后要缓存时绑定来源、限制寿命。

---

## 4. ws early data

```yaml
transport:
  type: ws
  path: /gateway
  max-early-data: 2048                        # 默认 0：不用
  early-data-header-name: Sec-WebSocket-Protocol   # 不写：放进路径
```

**已实现**（`transport/ws.rs` 的 `EarlyStream`、`connect_early`）。测试：服务端在回 101 之前就从 GET 里解出了"trojan 请求头 ∥ 第一段数据"（头里、路径里两种）；N 比请求头大、小；服务器先说话时 300ms 后只带请求头握手；101 被拒（错误里只有状态码）；10 秒超时；子协议回显。端到端经过 socks 入站跑 TCP、服务器先说话、UDP（第一个帧也进了 early data），以及 `max-early-data: 0` 时 `/x?ed=2048` 原样上线。和一个独立实现的服务端的 early data 入站互通（放在 `Sec-WebSocket-Protocol` 头里和放路径两种）。

**省下的是"等 101 才发第一段数据"的那个来回**：服务器从 GET 请求里就拿到 trojan 请求头和第一段数据，101 回来之前就开始处理。要服务端也开了 early data 才有用。

| 问题 | 做法 |
|---|---|
| 放什么 | `trojan 请求头 ∥ 第一次写的数据` 的前 `min(N, 总长)` 字节，URL 安全 base64、不补 `=`。剩下的 101 之后按顺序发。N 比请求头还短也要能用 |
| 放哪 | 写了头名就放这个头里；没写就接在路径后面、查询串之前（常见约定） |
| 响应 | 用 `Sec-WebSocket-Protocol` 送的话，允许服务器原样回一次这个值，或者不回；别的值、回多个都拒绝 |
| 什么时候握手 | **开了 early data 才推迟**（默认的 0 照旧：connect 里就握完 ws、发出 trojan 头）。`Stack::open` 照样先做完 TCP、TLS（含证书和 ECH），然后返回一个"延迟流"：拿着 TLS 流、trojan 头和时限，第一次写时才发 Upgrade |
| 服务器先说话 | 先来读的话起一个 300ms 的计时器，期间来了写就合在一起；到点只带 trojan 头发 Upgrade，SSH 这类的 banner 才回得来。`flush`、`shutdown` 也立即触发。不另起任务 |
| 取消和错误 | 状态"等第一次写 → 握手中 → 建立 / 失败"存在流上，读、写、flush、shutdown 都推进它。接受了 n 个字节就返回 `Ok(n)`，之后的错误在下一次读写报；握手、101 之后发剩下部分、它的 flush 出的错都记成"失败"，之后一直报同一个错。发出带 early data 的 GET 后就不能自动重拨重放 |
| 101 之后剩下的 | 之后的写排在它后面；读不等它：写堵住时（服务器先回数据、暂时不读上行），已经到了的下行照样交出去。读的时候顺带推进它和它的 flush，只读的调用方（服务器先说话、N 放不下整个请求头）也能把剩下的请求头发出去 |
| connect 的意思变了 | 开了 early data 时，connect 成功只说明 TLS 建好了，101 还可能失败：socks5 已经回了成功，之后连接被关掉（客户端多数是收到成功才发第一段数据，等它先写会死锁）。延迟的握手单独限时 10 秒，**从延迟流建好时算**（不用改 `Tunnel::connect` 的接口；调用方一直不读写也不会多出一轮时间）：首次读写、300ms 的等待、101 都在里面，有进度也不重新计时；每次开始握手、推进握手前都先按时钟看时限：过期后下一次读写直接 `TimedOut`，不发过期的 GET，已经在缓冲里的迟到 101 也不接受。握完（或者失败）就把时限和 300ms 的两个计时器丢掉，不留在时间轮里到点白唤醒连接。所以普通转发里两段加起来最长约 20 秒 |
| 健康检查 | 主动探测照旧以测试站最终的状态行为准：HEAD 或内层 TLS 的 ClientHello 就是第一次写。**被动触发有行为变化**：`max-early-data: 0` 时 ws 路径配错（403）在 connect 里就失败，会触发自动分组限频的被动探测；开了 early data，同样的 403 发生在 connect 返回之后，要等定时或手动探测才发现。延迟流的错误保留"WS Upgrade"这一阶段，以后由 Tunnel 接回被动探测 |
| UDP | 请求头留在延迟流里，第一个帧写进去时一起进 early data。失败由 `ready()` 报告，按现有的代号关掉通道 |
| 上限 | `max-early-data` 0 到 4096。只在开了 early data 时，build 按最长的编码（不补 `=`，和线上一致，有正好 8192 字节的边界测试）算整个 GET（请求行、所有头、末尾空行）不超过 8 KiB（不开的照旧，不让已有配置升级后失败）。头名要是合法 token，不能和自定义头、握手自己的头重复 |
| 日志 | 只记字节数，不记内容：里面有 trojan 的 key（56 字节，等同密码），放在路径里时 CDN 的访问日志也会记下，要提醒用户。路径方式时编码后的路径不写回 `Request.path`（Debug 用 `config::mask_url`，只遮用户信息、`?` 和 `#` 之后）；握手被拒的错误只带状态码，不带服务器给的整行。测试用能认出来的假 key 检查 Debug 和错误文本 |

路径里的 `?ed=N`（另一种常见写法）：原生配置照旧当普通查询串原样发（不改已有行为，有回归测试：`max-early-data: 0` 时 `/x?ed=2048` 原样上线）；以后做其他格式的配置导入时，在导入里把它换成 `max-early-data: N` + `early-data-header-name: Sec-WebSocket-Protocol`。

---

## 5. 阶段

每个阶段单独能合并，都先审设计、再实现、测试、审代码。

| 阶段 | 内容 | 验收 |
|---|---|---|
| 1 | 换 BoringSSL：节点 TLS、https 健康检查、证书三种信任、ALPN、半关闭；rustls 只留在测试里 | 现有测试全过；名字校验的反例；纯 TLS 关了写方向后还能读；release 依赖树里没有 rustls；NE 体积；和独立实现的服务端互操作；以后在真机上测并发握手时的 `phys_footprint` |
| 2 | ECH：写死的配置；严格模式（首包前拦住）、内外层证书、被拒后同 IP 重试一次 | BoringSSL 的 ECH 测试服务端：接受、旧 key 被拒后重试成功、外层证书错不重试、第二次被拒不再试、"格式对但不能用"的列表一个字节都不发 |
| 3 | ECH：DNS HTTPS 记录（`resolver`、`query-name`、缓存、CNAME、截断） | 假 DNS 上游：多条记录、mandatory、TTL 0、负缓存、并发只查一次、网络变化 |
| 4 | `client-fingerprint: chrome` | 抓 ClientHello 和固定版本的 Chrome 样本逐字段比：随机数、公钥、GREASE 的具体取值归一化，但保留 GREASE 的存在、位置和个数；只承诺冷握手（连续两次都 `session_reused == false`），不为此删掉样本里本该有的扩展；brotli 压缩证书的握手 |
| 5 | ws early data | 服务端扣住 101：GET 里已经有 `trojan 头 ∥ 第一段数据`；N 小于 / 等于 / 大于头长；路径和头两种放法；服务器先说话 300ms；101 失败；UDP |

推迟的：TLS 会话恢复、HTTPS 的 AliasMode、HPKE 不支持时换下一个 ECH 候选、延迟握手失败触发被动健康检查、其他格式的配置导入、更多指纹、系统根证书。

---

## 6. 字段约定（所有场景共用）

`tls` 和 `transport` 一样是跨协议的块：TCP 上的节点（socks、trojan，可以套 ws）、QUIC 上的节点（hysteria2）、DNS 的 `tls://` 和 `https://` 上游都用同一个 `tls`（`config::TlsConfig`），字段名和含义处处相同；
哪些字段在哪个场景能写，由场景各自检查（`transport/tls_config.rs`）。以后的入站（服务端 TLS）另建一个结构：服务端的"证书"是自己的证书和私钥，和客户端"信任谁"不是一回事。

### 6.1 字段

| 字段 | 写法 | 默认 | 含义 |
|---|---|---|---|
| `enabled` | 布尔 | 见 6.3 | TLS 可选的场景必须写；`false` 时不能再写别的字段（哪怕是默认值） |
| `server-name` | 域名或 IP | 节点：`server` 的主机名；DNS：地址里的 IP | 发 SNI（IP 不发）、校验证书的名字；ws 的 `Host`、DoH 的 authority 默认也用它。不改变连哪个地址 |
| `alpn` | 字符串或非空列表 | 由场景定（ws、DoT、DoH 不写也会发，见 6.3） | 按偏好排序；`[]` 报错 |
| `trusted-certificate` | PEM 文本（一张或多张） | 不写用内置根证书 | 只信任这些：CA 证书（可以是中间 CA）进证书库；自签的服务器证书逐字节比对（1.1 节） |
| `certificate-sha256` | 字符串或非空列表 | 无 | 服务器叶子证书完整 DER 的 SHA-256，命中任一个就认 |
| `public-key-sha256` | 字符串或非空列表 | 无 | 服务器叶子证书里**原样的** SubjectPublicKeyInfo（DER，含算法标识）的 SHA-256：从证书里取那一段，不从解析出的公钥重新编码（压缩形式的 EC 点会被改写）。换证书不换密钥、公钥的编码也没变时不用改 |
| `insecure` | 布尔 | `false` | 不校验服务器身份（链、名字、有效期都不看；握手签名照样要对）。防不了中间人 |
| `client-fingerprint` | `default`、`chrome` | `default` | ClientHello 照着谁的样子发（第 2 节）。`chrome` 还会改变 TLS 1.2 的套件、签名算法（不接受 Ed25519、P-521 的证书） |
| `ech` | 映射 | 不写就不用 | 第 3 节。写了这一块就要写 `ech.enabled`；`false` 时不能再写别的 |
| `ech.config` | 标准 base64 | 不写就查 DNS | 完整的 ECHConfigList（含 2 字节总长度）。是一个字符串，不是列表 |
| `ech.query-name` | 域名（可以是 `_8443._https.example.com` 这种服务名） | `server-name` | 查谁的 HTTPS 记录。只决定查谁，ECH 保护的还是 `server-name` |
| `ech.resolver` | DNS 服务器的 tag | 节点的 `server-resolver`，都没写按分流表选 | 用哪台 DNS 服务器查 |

两种指纹的值：64 个十六进制字符（字节之间可以用 `:`、`-`、空格分隔），或者 44 个字符的标准 base64（公钥指纹常见这种写法）。两种长度不重叠，不会认错；解出来必须正好 32 字节。

以后要加的：`trusted-certificate-path`（相对资源目录的文件，和 `trusted-certificate` 二选一，命名同规则集的 `path`）、客户端证书（mTLS）。

### 6.2 服务器身份：四选一

| 写了什么 | 怎么认服务器 |
|---|---|
| 都不写 | 内置根证书：链、名字、有效期、证书用途、链的策略（RSA 位数、SHA-1）都查 |
| `trusted-certificate` | 同上，信任锚换成给的证书（1.1 节） |
| `certificate-sha256` 或 `public-key-sha256` | **只按指纹认**：叶子证书（或它的公钥）的摘要命中任一个就通过。跳过 PKI 链、名字、有效期、服务器用途（EKU）的检查，也不走 1.1 节链的策略（RSA 位数、SHA-1）；握手签名照样要对，TLS 1.3 还会检查叶子的 keyUsage 允许签名 |
| `insecure: true` | 不认 |

四项互斥，同时写两项报错（`insecure: false` 就是默认，不算选了一项）；两种指纹也不能混写（"命中任一个"只在同一种里有清楚的含义）。

- 写了指纹就只按指纹认，不再叠加链和名字的检查：自签节点只写指纹就能用，不用再写 `insecure`。代价是证书过期了也照样认，换证书（或换密钥）时要同步改配置。
  "证书链和指纹都要通过"（公共 CA 的证书再固定指纹）这种组合不提供：只按指纹认已经能拦住冒充者，叠加的组合换证时更容易连不上。
- 校验在握手里做（BoringSSL 的自定义验证回调，`SSL_CTX_set_custom_verify`）：对不上就发 alert、握手失败。TCP、QUIC、DNS 共用这一处，协议不用在握手之后自己再查一遍；ws 的 Upgrade、early data、代理协议的密码、DNS 查询都在握手成功之后才发。
- 只按指纹认时，`client-fingerprint: chrome` 不发 Trust Anchor IDs（和自定义证书时一样，第 2 节）。

### 6.3 字段 × 场景

**协议限制**：这个场景的协议不允许，以后也不会支持；**暂不支持**：协议允许，只是还没做。报错时写明是哪一种（6.4）。

| 字段 | TCP 节点（socks、trojan） | QUIC 节点（hysteria2） | DNS `tls://` | DNS `https://` |
|---|---|---|---|---|
| `enabled` | 写了 `tls` 就必须写。socks 不写 `tls` 是明文；trojan 必须写 `tls`，明文写 `enabled: false`（[layers.md](layers.md) 第 1 节） | 可以不写或写 `true`；`false` 是协议限制（QUIC 的握手就是 TLS，最低 TLS 1.3，RFC 9001 4.2） | 同 QUIC：`false` 是协议限制（DoT 就是 TLS） | 同左（`https` 就是 TLS） |
| `server-name` | 支持 | 支持 | 支持 | 支持 |
| `alpn` | 支持，不写就不发。套 ws 时不写默认发 `http/1.1`，也只能写它：WebSocket over HTTP/2（RFC 8441）暂不支持。套 grpc 时默认发 `h2`，写了要包含它，对方必须选中它 | 协议限制：hysteria2 的认证是 HTTP/3 请求，必须协商出 `h3`（RFC 9114），内核固定发它；写了（哪怕是 `[h3]`）报错，提示去掉 | 暂不支持（固定发 `dot`，RFC 7858 没有规定 ALPN，`dot` 是 IANA 登记的） | 暂不支持（固定发 `http/1.1`；HTTP/2 的 DoH 暂不支持） |
| `trusted-certificate` | 支持 | 支持 | 支持 | 支持 |
| `certificate-sha256`、`public-key-sha256` | 支持 | 支持 | 支持 | 支持 |
| `insecure` | 支持 | 支持 | `true` 暂不支持（`false` 就是默认，可以写；RFC 8310 / RFC 9250 都有不认证服务器的机会式用法；没做是因为加密 DNS 不认服务器就防不了篡改，要做时再定） | `true` 暂不支持（同左；DoH 的安全性建立在认证服务器上，RFC 8484 第 10 节） |
| `client-fingerprint` | 支持 | 暂不支持（QUIC 里也有 ClientHello，只是要另抓 QUIC 的样本、模仿 QUIC 传输参数） | 暂不支持 | 暂不支持 |
| `ech` | 支持 | 暂不支持（ECH 可以用在 QUIC 上：RFC 9849；HTTPS 记录里的 `ech` 参数也适用于 QUIC，RFC 9848） | 暂不支持 | 暂不支持 |

组合上的限制：

| 组合 | 类别 | 理由 |
|---|---|---|
| `ech.enabled: true` + `insecure: true` | 协议限制 | ECH 被拒时要先验证外层 `public_name` 的证书，才能采信服务器给的新配置（RFC 9849 6.1.6、6.1.7） |
| `ech.enabled: true` + 任一种指纹 | 暂不支持 | 指纹认的是内层的服务器，不能拿去比外层 `public_name` 的证书，也不能代替那一步；外层另用什么认，还没设计 |
| ws + `alpn` 里有 `http/1.1` 以外的 | 暂不支持 | 见上表 |

### 6.4 报错

错误带上字段路径（`outbound \`x\`: tls: ...`）、哪个场景，并写明类别：

- 协议限制：`hysteria2 的 tls 不能写 alpn（协议限制：hysteria2 的认证必须协商出 h3，内核固定发它，去掉这一项）`
- 暂不支持：`hysteria2 的 tls 还不支持 ech（暂不支持）`
- 字段冲突：`trusted-certificate 和 certificate-sha256 只能写一个（服务器身份四选一）`

不认识的字段名（拼错了）照旧由 `deny_unknown_fields` 报"未知字段"，和上面三类分开。所有字段写成 `null` 都报错（不当成没写）。

### 6.5 和旧写法的对应（没发布过，不做兼容）

| 旧 | 新 |
|---|---|
| `certificate` | `trusted-certificate` |
| `insecure: true` + `pin-sha256`（hysteria2） | `certificate-sha256`（不用再写 `insecure`） |
| `pin-sha256` 不加 `insecure`，或者加 `certificate`（链和指纹都要过） | 没有等价写法：要么只按指纹（`certificate-sha256`），要么只按链（`trusted-certificate` 或内置根） |
| `client-fingerprint: none` | `client-fingerprint: default` |
| `ech.query-server-name` | `ech.query-name` |
| `ech.resolve` | `ech.resolver` |
| 节点、WireGuard 端点的 `server-resolve` | `server-resolver` |
| `ech: {}`（悄悄当成没开） | 报错：要写 `enabled` |
