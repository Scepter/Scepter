# DNS 上游的传输：TCP、DoT、DoH

第一版 DNS 只有 `udp://`，截断（TC）的应答直接报错。这一版加上 TCP、DoT（DNS over TLS）、DoH（DNS over HTTPS），
并补上 UDP 截断后用 TCP 重查。

---

## 1. 范围

| 项 | 这一版 | 理由 |
|---|---|---|
| `tcp://` | 做 | 只用 tokio 和 `Dialer` |
| UDP 截断后用 TCP 重查 | 做 | 内核的 A/AAAA、ECH 查询现在遇到截断只能失败 |
| `tls://`（DoT） | 做 | TCP 的分帧加现有的 BoringSSL `Connector` |
| `https://`（DoH） | 做，只用 HTTP/1.1 | 手写一个有界的 HTTP/1.1 读取（`httparse` 解析头），连接池和 DoT 共用。RFC 8484 只是**推荐** h2，主流公共 DoH（Cloudflare、Google、阿里、腾讯）都接受 h1。h2（多路复用）等真机测过排队延迟再决定，`h2` 依赖要占 NE 体积 |
| DoQ、DoH3 | 推迟 | 没有 QUIC 栈。等代理协议也需要 QUIC 时一起选 |
| `detour`（查询本身走代理） | 这一版推迟，后来单独一期做了 | DNS 在出站之前建好，出站又引用 DNS（`server-resolver`、ECH），要先做依赖图和环检测；父查询占着名额再让节点解析也会自锁。见 [dns-detour.md](dns-detour.md) |
| 上游地址写域名（bootstrap） | 推迟 | 同上。这一版用 `tls.server-name` 解决"IP 拨号、按域名验证书"的常见需求 |
| HTTP `Age` 扣减 TTL | 做 | RFC 8484 5.1 要求，POST 也不例外，见第 6 节 |

---

## 2. 配置

```yaml
dns:
  servers:
    - { tag: lan,    address: udp://192.168.1.1 }
    - { tag: stream, address: 'tcp://[2001:db8::53]:5353' }
    - tag: dot
      address: tls://1.1.1.1                  # 证书里有 IP SAN，不用写 server-name
    - tag: doh
      address: https://223.5.5.5/dns-query
      tls:
        server-name: dns.alidns.com           # SNI、证书校验名、HTTP Host 都用它
    - tag: private
      address: https://192.0.2.53:8443/q?x=1
      tls:
        server-name: resolver.example
        trusted-certificate: |                # 只信这些，代替内置根证书
          -----BEGIN CERTIFICATE-----
          ...
```

| 写法 | 默认端口 | 说明 |
|---|---|---|
| `udp://IP[:端口]` | 53 | 和以前一样。IPv6 可以不加方括号（不带端口时） |
| `tcp://IP[:端口]` | 53 | |
| `tls://IP[:端口]` | 853 | |
| `https://IP[:端口][/路径[?查询]]` | 443 | 不写路径用 `/dns-query`；路径和查询串原样发送。IPv6 要加方括号 |

- 地址只能是 IP，写域名时报"要写成 IP（暂不支持域名）"，提示可以用 `tls.server-name`。
- `tls`（只有 `tls://`、`https://` 能写）：和节点同一个块（[tls.md](tls.md) 第 6 节），能写 `server-name`、`trusted-certificate`、`certificate-sha256`、`public-key-sha256`；`enabled` 可以不写，写 `false` 报错。
  不写 `server-name` 时按 IP 校验证书（IP SAN）、不发 SNI。`insecure`、`alpn`、`client-fingerprint`、`ech` 暂不支持（6.3 节）。
- 拒绝：userinfo、fragment、端口 0、明文 scheme 带路径或 `tls`、未知 scheme（错误里列出四种）。
- `bootstrap` 不是字段，写了就是未知字段报错（`deny_unknown_fields`），不会静默直连。（这一版 `detour` 也不是字段，后来由 [dns-detour.md](dns-detour.md) 加上。）

---

## 3. 截断（TC）的处理

### 3.1 统一的应答检查

`udp::exchange` 现在在外面比 ID，再交给 `parse`；`decode_response` / `decode_https` 在问题对上后把 TC 当错误。改成：
传输层收到报文后先做**头部检查**（长度、ID、QR、问题和请求一致），通过后看 TC：

- 没有 TC：交给 `parse`（和现在一样）。
- 有 TC：返回 `Truncated`，由上层决定怎么办。到问题段结束就够判断，后面的记录可以是半截的。

UDP 上头部检查不过的包照旧丢掉继续等；TCP、TLS、HTTPS 上（一条连接一个查询）不过就是错误，连接不回池。

签过名的客户端查询（TSIG、SIG(0)）：不换 ID（SIG(0) 连头部一起签），DoH 也不把 ID 改成 0，不加 ECS；
签过名、放得下的 TC 应答原样交给 UDP 客户端（重建会去掉签名）。转发给客户端的完整应答要整个读得下去（每条记录的边界、OPT），
半条记录不交出去。

客户端的查询头部读得出、问题却不是正好一个（问题数不是 1，或者问题部分读不下去）时本地回 FORMERR（只有头部），
不静默丢掉让客户端等到超时；读不出头部的、应答报文不回答。

客户端的 AXFR、IXFR（区传送）本地回 NOTIMP：在 TCP 上它们的应答是好几个报文，读完第一个就还回池的话，
后面的会被下一个查询读到。

### 3.2 各种情况

| 谁在问 | 上游 | 怎么问 | 收到 TC |
|---|---|---|---|
| 内核（路由、拨号、ECH） | `udp://` | UDP | 同一个 IP、端口用 TCP 重查（同一个查询名额、同一个总时限） |
| UDP 来的客户端查询 | `udp://` | UDP | 交给客户端（见下面的大小检查），客户端自己换 TCP 来问 |
| TCP 来的客户端查询 | `udp://` | **直接 TCP**（同一个 IP、端口） | 原样交给客户端 |
| 任何 | `tcp/tls/https` | 配置的协议 | 内核：报错，不缓存；客户端：原样（经过下面的大小检查） |

TCP 来的查询直接用 TCP（RFC 5625 4.4.1）：先 UDP 的话，UDP 丢包而 TCP 正常时客户端只能等到超时，太大的查询也发不进 UDP。
代价是只监听 UDP 的上游回答不了 TCP 来的查询。所以 `udp://` 上游也有一个 TCP 连接池（第 4.2 节），惰性建立，不用就没有连接。

**交给 UDP 客户端之前统一检查**（不管上游是哪种）：应答超过客户端能收的大小（查询里 OPT 的 UDP 大小，没有 OPT 或小于 512 按 512，
最多 65000：IPv4 的 UDP 最多 65507 字节，SOCKS 的 UDP 头还要占地方），或者应答本身带 TC（截断的应答后面可能是半条记录），
都在**本地**重建一个只有头、问题（查询带 OPT 时还有一个空的 OPT）的 TC 应答，错误码照抄上游的（TC + NXDOMAIN 不能变成
TC + NOERROR），客户端换 TCP 再问。
不按字节截断原来的应答：会留下半条记录、悬空的压缩指针。

### 3.3 EDNS 和 padding

- 发给 `udp://`、`tcp://` 的内核 A/AAAA 查询和以前一样不带 OPT（HTTPS 查询本来就带）：有了 TC 重查，大应答也能拿到；
  不带 OPT 也不会碰到不认 EDNS、回 FORMERR 的老服务器。
- 发给 `tls://`、`https://` 的内核查询（A、AAAA、HTTPS）都带 OPT（1232），并加 padding（RFC 7830 选项 12），
  按 RFC 8467 补齐到 128 字节的倍数（长度不含 TCP 的 2 字节前缀）。A/AAAA 解码时读 OPT 里的扩展错误码，非 0 当服务器报错。
- 客户端转发的查询原样发，不补 OPT 也不加 padding。

---

## 4. 连接

### 4.1 TCP 分帧

2 字节大端长度 + 报文，写完 flush。读：先读长度（12 到 65535，小于 12 是错误），再读满。`tunnel::serve_dns` 的入站分帧也用同一组函数。

### 4.2 连接池（`tcp://`、`tls://`、`https://` 共用）

每台上游一个池，**一条连接同一时间只跑一个查询**（不做 pipelining，省掉读任务、乱序分发和取消后迟到 ID 的管理）。

| 参数 | 值 |
|---|---|
| 每台上游最多几条在用的连接（建立中 + 使用中；空闲的另算） | 4，满了排队，排队算在总时限里 |
| 最多保留几条空闲 | 2，多的直接关 |
| 空闲多久关掉 | 30 秒 |

- 惰性建连，空闲的后进先出。
- 只有**完整地读完、检查通过**的连接显式还回池，而且要等调用方解析完应答：报文格式不对（记录读不下去等）的连接不再用，
  服务器明确报错（错误码）、回答了用不了的 CNAME 链（超过 16 跳、成环、同一个名字指向不同的名字）的照样还回去。
  取消、超时、半帧、HTTP 边界不清的连接随 future 一起丢掉（关闭）。
  内核自己的查询等待的人走了不算取消：合并查询由任务推动着查完（`dns/flight.rs`），连接照样还回去；
  只是有查询在排队等名额时它马上放弃（4.3），读到一半的连接随它关掉。
- 空闲回收：有空闲连接时池起一个任务（拿着 `Weak`），睡到最早的到期时间，清掉过期的；空闲清空就退出。池被丢掉（实例停止）时任务下次醒来就退出，连接随池关闭。`build` 时不起任务。
- **旧连接重试**：从池里拿的旧连接，写失败或者还没读到应答就 EOF / reset（服务器关了空闲连接），丢掉它，用**新连接**再试一次。新连接的失败、证书错误、协议错误、DNS 错误码不重试。客户端转发的只有标准查询（opcode 0）才重试。
- **换网**（`Dns::network_changed`）：池的代次加一，清空空闲连接，**连接名额整个换一份新的**，并通知旧网上还在问的查询
  **马上放弃**（释放全局的 `dns-inflight` 名额，否则 `dns-inflight: 1` 时一个卡在旧网握手的查询能挡新网 5 秒）。
  在旧名额上排队的醒来后改等新名额。`udp://` 的 UDP 查询照旧回答等它的人（结果不写缓存）；但截断后的 TCP 重查在查询开始后
  换过网就放弃（那是在旧网上新建连接）。
- **停止实例**：`Tunnel` 停止时关掉所有池（清空空闲、之后还回来的也关掉）。`Control` 可能还拿着 `Tunnel`，不能靠 drop。
- 每个 socket 都经过实例的 `Dialer`（`Protect`），包括 TC 回退的一次性连接。

### 4.3 名额和总时限

- `QUERY_TIMEOUT`（5 秒）还是整个查询的总时限：等名额、等池、建连、TLS、收发、TC 回退、旧连接重试都在里面。
- 顺序：先等这台上游池里的连接名额，再占全局的 `dns-inflight`。慢的 TLS 上游排队的查询不占全局名额。
- TC 回退和旧连接重试都在同一个名额里做，不再调一次 `Upstream::send`（`dns-inflight: 1` 时会自锁）。
- 等待的人都走了还在查的内核查询（拨号丢掉的另一族，`dns/flight.rs`）只用空着的名额，不让有人等的查询多等：
  只要有查询在排队等全局名额或者连接名额（哪台上游的都算，它自己要排队也算），它马上放弃，让出占着的名额和连接。
  没人排队时照样查完、写进缓存，最多到它自己的总时限。不然上游一直不回答某一族时，被丢掉的查询会占着名额
  问到超时（约 4 秒），挡住别的域名。
- 合并（flight）、缓存都在传输之上，不变。
- 转发的客户端查询（换 ID、加 ECS 的副本）**拿到名额以后**才构造：TCP 入站上排队的大查询不多占一份内存。
  内核自己的查询只有几十字节，进传输层之前就编码好：名字编码不了（空标签、超长）时还没碰连接就失败，
  不会把从池里借来的连接关掉（入站给的域名只 normalize 过，客户端能反复这样请求）。

---

## 5. DoT

TCP 连上后 `Connector::connect`（`Trust::Builtin` 或 `Trust::Pem`，指纹 `none`，ALPN `dot`；服务器不选 ALPN 也行），之后就是 4.1 的分帧和 4.2 的池。

## 6. DoH（HTTP/1.1）

请求（ALPN `http/1.1`，服务器选了别的协议就报错）：

```
POST /dns-query HTTP/1.1
Host: dns.alidns.com            # server-name 或 IP（IPv6 加方括号），端口不是 443 时带上
Content-Type: application/dns-message
Accept: application/dns-message
Content-Length: N

<DNS 报文，ID 为 0>
```

- 报文的 ID 设成 0（RFC 8484 4.1），应答的 ID 也要是 0；交给客户端前换回它的 ID。
- 应答：跳过 1xx（最多 4 个，101 是错误），之后要 2xx（204、205 没有正文，是错误），`Content-Type` 是 `application/dns-message`（忽略参数、大小写）。
  3xx 不跟随（不能把查询交给没配置的地方），4xx/5xx 是错误。
- 头部（含 1xx 和 trailer）一共最多 8 KiB。正文：`Content-Length`；或 `chunked`（含终止块、trailer）；两者都有、
  `Content-Length` 冲突、有 `Content-Encoding`（不是 identity）是错误。都没有时读到 EOF，连接不回池。正文 12 到 65535 字节，
  按累计长度检查，不 `read_to_end`。
- 应答带 `Connection: close`、读完后还有多余字节（服务器提前发了别的）时连接不回池。
- 只有用到的头（`Content-Length`、`Transfer-Encoding`、`Content-Encoding`、`Connection`、`Age`、`Content-Type`）按文本读，
  别的头里不是 UTF-8 的字节（HTTP 允许 obs-text）不影响应答。
- chunk 的长度行（含扩展）单行最多 1 KiB，所有 chunk 的长度行和 trailer 一共算在 8 KiB 的头部额度里，扩缓冲前检查。
- 每条连接串行，keep-alive。
- **`Age`**：应答有 `Age` 头（非负整数）时，所有 TTL 减去它（不低于 0）：内核的地址缓存、否定缓存、ECH 缓存、反查用的是减过的；
  转发给客户端的应答原地改每条记录的 TTL（跳过 OPT：它的 TTL 字段是扩展错误码、版本、DO）。授权部分的 SOA 先取 TTL 和 MINIMUM 中小的再减
  （否定应答能缓存的是两者中小的，只减 TTL 的话 `TTL 300、MINIMUM 30、Age 40` 还剩 30 秒）。截断的应答（后面可能是半条记录）、
  签过名的（TSIG、SIG(0)）不改。

## 7. ECS（客户端子网，RFC 7871）

```yaml
- { tag: ali, address: udp://223.5.5.5, client-subnet: 1.2.3.0/24 }
- { tag: g, address: https://8.8.8.8/dns-query, client-subnet: 2001:db8::1 }   # IP：IPv4 取 /24、IPv6 取 /56
```

- 每台上游一个 `client-subnet`。要不同的子网就配两台地址相同、tag 不同的服务器，
  用分流表选；缓存按服务器 tag 分开，不会串。fake-ip 不能写。
- 选项：FAMILY、SOURCE PREFIX-LENGTH、SCOPE 0，地址只留前缀那么多字节，前缀以外的位清零（RFC 7871 6）。
- **内核的查询**：带 ECS 就总是带 OPT（明文上游也带），加密上游的 padding 在 ECS 之后算。
- **客户端的查询**：客户端**自己带了 ECS 就不动**（包括表示"别用我的子网"的 `/0`，RFC 7871 7.1.2）。
  不覆盖：换掉的话上游回显的是我们的子网，和客户端问的对不上（7.3），校验 ECS 的客户端会丢掉应答。
  没带时加上：已有 OPT 的在后面加一个选项（别的选项、DO、UDP 大小照抄），没有 OPT 的加一个 OPT（1232）。
  改不了时原样转发：有 TSIG、SIG(0)（签的是整个报文）、OPT 不是最后一条、OPT 本身不对（让上游报错）、加上后超过传输的上限
  （连接上 65535 字节，UDP 65507 字节）。先只扫描决定加不加，拿到名额后才复制。
- **回显的检查**：上游应答里的 ECS 要和**实际发出去的**一样（我们加的，或者客户端自己带的；FAMILY、前缀长度、地址，SCOPE 不管），
  不一样的是在回答别的子网，当坏包（UDP 上丢掉接着等，连接上直接失败），不进缓存、不进反查表。没有 ECS 是可以的（上游不支持）。
  截断的应答不查（后面可能是半条记录，反正交给 UDP 客户端前会重建）。
- **还给客户端前去掉我们加的**：只加了 ECS 的去掉这个选项；OPT 也是我们加的整个去掉（客户端没带 OPT 时应答不该有，
  RFC 6891 7），但带着扩展错误码时留着 OPT。客户端看到的和它自己问的一样。上游没回显、OPT 也是客户端自己的就不用改。
  上游回显了 ECS、格式正确、但去不掉时（上游把 OPT 放在别的记录前面、签过名）回 SERVFAIL：原样交出去会把配置的子网告诉客户端。
  没回显时只是多一个我们加的 OPT，去不掉就带着它交出去，不把能用的答案换成 SERVFAIL。
  格式坏的 OPT 在这之前就按坏包处理（UDP 上丢掉接着等，连接上直接失败）。加过 ECS 的截断应答不管客户端从 UDP 还是 TCP 来，
  都换成本地重建的 TC（后面可能是半条记录，去不掉回显的子网）。
- 已知限制：客户端没签名、上游却对应答做了 SIG(0) 签名时，换回客户端的 ID 后签名就对不上了（客户端一般也不验）。
- 不做：按分流规则改子网、去掉客户端的 ECS（隐私）、按客户端来源地址自动算子网。

## 8. 内存

- 读应答按声明的长度分配（最多 64 KiB），不给每个在途查询预分配 64 KiB。HTTP 头的读缓冲 8 KiB 上限，按需增长。
- 每台上游最多 4 条 TLS 连接。ECH 查询仍有 4 KiB 的应答上限（`MAX_HTTPS_RESPONSE`）。

## 9. 测试

- 单测：分帧（长度边界、半帧）、TC 判断（错 ID / 错问题带 TC 的不触发；问题对、记录半截的触发）、本地 TC 应答、padding 长度、
  HTTP 读取（定长、chunked 带 trailer、EOF 结束、1xx、3xx、错误 MIME、超长、提前 EOF、Connection: close）。
- 端到端：本机同一端口的 UDP + TCP 假上游，`dns-inflight: 1` 下一次 TC 正好一次 TCP；TCP 来的查询直接走 TCP；
  UDP 客户端收到超大应答、TC 应答时拿到本地的 TC；池：复用、并发上限、空闲回收（虚拟时间）、
  服务器关旧连接后重试一次、换网后旧连接不回池。
- TLS：`rcgen` 签证书，`tokio-rustls` 做 DoT / DoH 服务端，覆盖 IP SAN、域名 SAN + server-name、名字不对、自定义 CA。
- 互通：用公共 DoH / DoT（1.1.1.1、223.5.5.5、8.8.8.8）手动验，
  并和一个独立实现的 DNS 客户端问同一个服务的结果对照。
- ECS：编码（前缀清零、字节数）、客户端查询的改写（替换、保留别的选项、TSIG 不改）、内核查询带上。
- iOS：未签名 Release NE 体积（基线 7.87 MB）。
