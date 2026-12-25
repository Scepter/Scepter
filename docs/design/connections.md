# 连接信息和日志

内核记下每条连接的来龙去脉（从哪来、去哪、命中哪条规则、走哪条出站链、传了多少字节、怎么结束的），
宿主可以按游标读取、关闭单条或全部连接；最近的日志也按同样的方式读取。
iOS 上 App 经 IPC 拉取（[app-ipc.md](app-ipc.md) 第 6 节），Control API（[control-api.md](control-api.md)）读的是同一份数据。

两条红线：

- **为了显示不能改变转发行为**：不为了连接表多查 DNS、不再 pick 一次分组、不为了统计改变 UDP 通道的共用方式。
- **不虚报**：不知道的不写 0（共用通道的 UDP 下行），受理关闭不等于已经关闭，截断的不叫全量。

做法：连接由持有它的一方登记，字节用原子计数，记录规则和出站链，可以按 ID 关闭，关闭项带最终计数。
不定时推整张表，也不做通用事件日志。

---

## 1. 一条记录是什么

| 网络 | 一条记录 | 什么时候登记 | 什么时候结束 |
|---|---|---|---|
| TCP | 一条连接（socks5 CONNECT、direct、TUN 接管的） | 进入 `Tunnel::connect`（有了目标之后；socks5 握手中的不算）；TUN 的从第一个 SYN 开始（SYN 上路由） | 转发结束、建立失败、被关闭；TUN 的还有：SYN 上被拒绝、握手没完成（5 秒）、客户端 RST |
| TCP 劫持的 DNS | 一条连接（上面可以问多次） | 同上 | 客户端问完、空闲超时 |
| UDP | 一个 **flow**（同一个来源发往同一个目标） | 映射拿到 flow 名额、开始路由时 | flow 被删掉（空闲、腾名额、通道坏了、路由失败、映射结束、被关闭） |

- UDP 不按映射记：同一个来源的两个目标可能命中不同规则、走不同出站。也不按通道记：通道是多个 flow 共用的。
  flow 删掉后下一个包重建，是一条**新**记录。
- TUN 的 `system-dns` 查询不建映射、不路由（[architecture.md](../architecture.md) 第 1 节），也不进连接表：
  每个查询换一个源端口，记下来只会刷屏。
- 内核自己发起的连接（健康检查、DNS 上游）不是客户端的连接，不记。
- 和 `Stats` 分开：`stats` 是资源占用（TCP 名额在握手前就拿了，socks5 UDP 关联的控制连接也占一个），两边的数不要求相等。

## 2. 字段

| 字段 | 内容 |
|---|---|
| `id` | 这次运行里不重复的编号（见第 4 节，就是它打开时的序号） |
| `network`、`inbound`、`source` | 来自 `Metadata` |
| `destination` | 客户端要去的地址（反查、改写之前）；ICMP 没有端口，`source`、`destination` 都只是 IP |
| `echoId` | ping 的 Echo ID（`network` 是 `icmp` 时才有） |
| `domain` | 目标是 IP 时反查到、嗅出的域名：`fake-ip` 换回的（会替换目标），real-ip 的提示或从首包嗅出的（只给规则用，[sniff.md](sniff.md)）。`domainSource` 是 `fake-ip` / `hint` / `tls` / `http` / `quic` |
| `override` | 规则把目标改写成了什么（没改写时没有） |
| `resolved` | 路由时为了匹配 IP 规则解析到的地址（最多 8 个）和回答的 DNS 服务器。**不是实际连的 IP**：direct 拨号可能另外解析，代理节点在远端解析 |
| `rule` | 命中的终点规则：用户规则写成 `#序号 条件`（序号按配置顺序，从 1 开始，不算内置规则），`final`，内置的 `system-dns` |
| `chain` | 这一次选出的出站链：分组从外到内，最后是节点。劫持的 DNS 是 `hijack-dns`，被规则拒绝的是 `reject` / `reject(drop)`（[reject.md](reject.md) 第 7 节），路由失败时是空的 |
| `via` | 节点经过的 detour 路径，每一跳写成 `分组/…/节点`，从近到远（`A.detour=B`、`B.detour=C` 时是 `[B, C]`，本机先连 C）；没有 detour 是空的。App 显示成「经过」（[layers.md](layers.md) 3.1） |
| `upload` / `download` | 字节数，见第 3 节。`download` 为 `null` 表示没法算（共用通道的 UDP） |
| `start` | 开始的墙钟（Unix 毫秒），只用来显示 |
| `phase` | `connecting`（路由、拨号中）/ `active` / `closed` |
| `end`、`reason`、`error` | 关闭后才有：结束的墙钟、原因、错误文本（最长 256 字节） |

原因：`done`（正常结束）、`error`（带 `error`）、`closed`（被宿主关闭）、`idle`（UDP flow 空闲删掉；TCP 半关闭以后两个方向都太久没有数据）、
`network-changed`（换网）、`reloaded`（重载了配置，见 [reload.md](reload.md)）、`stopped`（内核停止）、`rejected`（被规则拒绝，字节是 0/0，UDP 的下行也是已知的 0）。

不做：进程归属（iOS 拿不到）、实际连上的对端地址。

## 3. 计数和关闭

**字节按客户端这一侧算**：上行是从客户端读到的，下行是写给客户端的；不算代理协议的包头和握手。

- TCP：给客户端那一端包一层，`poll_read` 加读到的字节，`poll_write` 加写出的字节，各一次 relaxed 原子加。
  转发还是 `copy_bidirectional`。劫持的 DNS 连接同样包（含两字节长度头）。
- UDP 上行：`transmit` 交给通道成功时加（排进 trojan 通道的队列也算）。攒着的包发出去时才算，丢掉的不算。
- UDP 下行：**独占通道**（fake-ip、override 的 flow）上的回包都属于它，交给会话时加。
  **共用通道**分不清回包属于哪个 flow：同一个地址可能被两个 flow 当作目标，旧 flow 的迟到回包也会落到同一地址的新 flow 上，
  full-cone 下没联系过的地址也能发来。所以下行是 `null`，不按地址猜。劫持的 DNS flow 按应答算。

计数器在 `Entry` 里，转发路径直接加；**关闭记录存的是关账时的值**，之后不再变，谁什么时候读都一样。
关账之后才完成的加法（比如被 abort 的收包任务刚好交出一个包）不算进去：为了这一点让每个 UDP 包都拿锁不划算。
劫持的 DNS flow 被关闭后，之后才回来的上游应答不再交给客户端（也就不算）；检查和交付之间还有极窄的窗口，
正在交付的那一个可能照样交出去。

**关闭是请求**：记录里一个标志加一个指向 owner 的 `Notify`，先置标志再 `notify_one`（没人在等时留一个许可，不会丢唤醒）。

- TCP：每条连接一个 `Notify`。`connect`（路由、拨号）和 `serve`（转发、回答 DNS）都等它；进入时先看标志。
  socks5 回复成功的那一下不等它（写给本地客户端，很快），进入 `serve` 时马上看到。被关闭的连接不触发节点的被动测试。
- UDP：一个映射一个 `Notify`。映射被唤醒后扫一遍自己的 flow，删掉标了关闭的（按 id 认，不会删掉同一目标重建的新 flow）。
  只删 flow 和它独占的通道（还在建立的，建立任务一起停掉），不动共用的通道。已经发出去的包收不回来，
  下一个包会建新的 flow：关闭不是封禁。
- UDP flow 等通道建好才算 `active`（路由完、通道还在建立时是 `connecting`）。
- 全部关闭：锁内给当时所有活跃的记录置标志、唤醒（不移出活跃表，owner 关账时才移），返回几条。之后新来的不受影响。

**结束**：owner（TCP 的连接任务、UDP 的 `Flow`）持有唯一的登记，drop 时搬进关闭记录，任何退出路径（包括 abort）都会关账。
各个出口在 drop 前写下原因：TCP 连上之后先记成"还没开始转发就结束了"（socks5 回复成功时客户端断了就是它），
`serve` 结束时改成实际的结果；UDP flow 删掉的每条路径各写各的（空闲、fake-ip 映射被回收、通道坏了、路由失败、被关闭、
映射结束的原因）。没写的（UDP 会话结束时映射被 drop）是 `done`。内核停止期间结束的一律是 `stopped`（宿主关闭的除外）：
这时的出错多半也是停止打断的。

## 4. 读取：游标

表属于一次运行（`Tunnel`）。一个单调计数器给三种事件编号：**打开**（连接的 `id`）、**更新**（`phase`、规则、链变了）、**关闭**。
活跃的记录记着自己最后一次打开或更新的序号 `rev`，关闭记录记着关闭序号 `seq`。编号和发布在同一把锁里完成。

`connections(since S, limit L, with_active)`，`S` 是上一次的 `next`，第一次传 0：

1. 锁内取 `H` = 当前序号。候选：活跃的里 `rev > S` 的（完整行），关闭记录里 `seq > S` 的（完整行，带结束信息）。
   在窗口里打开又关闭的只出现一次（关闭的那条）。行在锁内复制出来，内容就是 H 时的样子。
2. **按序号（`rev` / `seq`）排序**（不是按 id），取前 `L` 个（至少 1 个）。还有没取的：`more = true`，`next` = 最后一个的序号；
   全取完了：`more = false`，`next = H`。
3. `with_active` 时附上 H 时刻**所有活跃连接**的 `[id, upload, download]`（不截断）。
4. `gap`：`S` 小于最后一个被挤出关闭记录的序号（相等不算）→ 关闭历史缺了一段。
5. `S` 比 H 还大（别的运行的游标）当成 0。

App 的做法（`ConnectionFeed`）：

- 活跃的按 id 放进字典，收到的活跃行覆盖（幂等）；收到关闭行就从活跃里删掉、放进最近关闭（按 id 去重，最多 256 条）。
- 每轮（1 秒）的**第一页**要活跃名单：更新字节，**删掉不在名单里的活跃行**（它在 H 之前关了；关闭行要么读到过，要么被挤掉了）。
  名单每轮要一次，翻页时不重复要；流量再大、追不上，每轮也能校准一次。
- `more` 时马上读下一页，一轮最多 8 页，读不完等下一轮。这是**滚动追赶**，不是固定边界的分页：翻页期间新发生的变化进下一页
  （[app-ipc.md](app-ipc.md) 第 6 节"所有页固定在第一页的截止游标上"对连接表不适用）。
- `gap` 在一轮里取"或"：一页报了缺口，后面的页不报也还是缺了。第一次读（从 0 开始）本来就只能看到保留着的，不算缺。
- 换了运行（回复的 `run` 变了）：从 0 读，按旧游标读的那一页丢掉。新运行的表在后面拼，**这一轮读完一次换掉**显示的，
  中间不出现空列表（没读到底的下一轮接着补，变化再快也不会一直不显示）。界面看到的活跃、最近关闭、速度、缺口、
  运行身份和所属的连接（`epoch`）都是一轮读完才一起发布的；页面只显示和现在这次连接对得上的，重连后回到页面的第一帧
  不会把上一次连接的表当成现在的。
- 连接中、重新连接、断开中**保留**上一次的（运行没换的话连上后接着游标读）；确认没在运行（读到过 VPN 配置、而且离线）才清空。
  这期间不发关闭命令（不知道连接还归不归这次运行），也不排队，告诉用户稍后再试；正在读的已经是另一次运行时也不发。
- 详情页按 (run, id) 找：找到了显示最新的；还不能确定（关闭记录可能在没读到的页里、正在重新连接）时保持上一次的样子；
  确实不在了（换了运行、确认没在运行、读到表的最后也没有它）才说"已经不在记录里了"。
- 没有游标过期：活跃的总能从表里重新算出来，关闭历史缺了就是 `gap`。
- 字节是读取时采的样，不是事件：不为字节变化编号，`H` 不变时字节也可能变大。

## 5. 日志

内核不初始化日志（[lib.rs](../../src/lib.rs)）。`scepter::logs` 提供两样东西，由宿主决定用不用：

- `LogBuffer`：最近的日志，条数和字节数都有上限（宿主给），满了挤掉最旧的。每条 `{seq, time, level, message}`，
  `message` 是消息加上其余字段 `key=value`，**边格式化边限长**，最长 4 KiB（超长的值不会先整个格式化出来再截）。
- `layer(buffer, hook)`：tracing 的 Layer。每条日志格式化一次，先放进缓冲（锁内编号），再交给 `hook`。
  级别过滤由宿主的 subscriber 做，`hook` 自己再挑。

`read(since, limit, max_bytes)` 返回 `{records, next, gap, more}`：序号连续，`gap` 是 since 之后有被挤掉的，
条数、消息字节数到上限就停（至少一条），`since` 比最后一条还大时当成 0。

tracing 的 subscriber 是进程全局的，所以缓冲是**进程级**的，不属于某一次运行：启动失败的日志也在里面，
同一个扩展进程里上一次运行的尾巴也在。游标属于扩展进程：App 每换一个**进程**从 0 重新读（同一个进程里重连不重读），
页面上叫"实时"，不叫"本次运行的日志"。

App 一轮读到的和游标一起交给界面：同一个进程接在显示的后面；换了进程时整批换掉，中间不出现空白，读到一半出错就不换、
下一轮从头再读。连接中、断开中保留显示的。"实时""文件"两个来源各自记错误；"隧道没有运行"由页面按确认的离线状态显示，
不写进错误。停在最底下时有新日志跟着滚到底；往上翻看时不动，回到底部又接着跟（只看用户自己的滚动）。

各个宿主：

| 宿主 | 做法 |
|---|---|
| iOS / macOS 的 NE（FFI） | 进程里装一份缓冲（2048 条、256 KiB）。`scepter_set_logger` 的回调只收不低于 `callback_level` 的（扩展用 WARN），INFO 不再跨 FFI。扩展把回调收到的和自己的生命周期日志写进 App Group 的文件：隧道没在运行时（启动失败、被系统停掉）App 读它 |
| App | 日志页两个来源：「实时」经 IPC 拉缓冲（1 秒一次，只在看得见时，隧道连着才有）；「文件」是告警和生命周期，什么时候都能看。级别筛选只是显示的过滤 |
| 命令行 | 照旧 `RUST_LOG` 输出到终端；配了 `control-api` 时另装一份缓冲（2048 条、512 KiB），Control API 读它（[control-api.md](control-api.md) 5.6） |
| 以后的桌面 App | 装同一个缓冲，读法相同 |

以前 App 每秒读文件尾 64 KiB、按 ` -> ` 找路由行；连接信息现在从连接表来，日志页不再解析文本。

## 6. 接口

```rust
Control::connections(since, limit, with_active) -> ConnectionPage
Control::close_connection(id) -> bool        // 受理了（还活跃）返回 true
Control::close_all_connections() -> usize   // 受理了几条
scepter::logs::LogBuffer::read(since, limit, max_bytes) -> LogPage
```

FFI：`scepter_connections(instance, since, limit, with_active)`、`scepter_close_connection(instance, id)`、
`scepter_close_all_connections(instance)`、`scepter_logs(since, limit)`（没有 instance，消息约 64 KiB 一页），
都返回 JSON 或整数，约定同 `scepter_groups`，见 `ffi/include/scepter.h`。

IPC（协议版本 2，[app-ipc.md](app-ipc.md) 3.4）：`connections`、`logs` 只读；`closeConnection(id)`、`closeAllConnections` 带 run。
每页最多 64 条连接、500 条日志。日志的游标属于扩展进程（回复带进程的 UUID），不属于某次运行。
App 的行、详情页、关闭命令都带着 `(run, id)`：换了运行后，旧界面上的关闭不会落到新运行的同号连接上。

回复大小：现在只限条数，没有按编码后的字节硬限。平常的量：连接一页 64 行，每行几百字节；活跃名单每条约 25 字节，
iOS 默认上限（TCP 192、UDP flow 2048）下最多约 56 KiB；日志一页的消息约 64 KiB（JSON 转义前，中文不转义），平时几 KiB。
这不是上界：出站的 tag 写得很长时每行都重复它，日志里有大量要转义的控制字符时 JSON 会膨胀好几倍，`limits` 调大时名单跟着变大。
真机上回复太大出了问题，再按编码后的字节分页（名单分段收齐之前不能按"不在名单里"删行）。

## 7. 速度和流量图

分工：**总速度和流量图用内核按秒记的流水账**，每条连接的速度由宿主两次读数相减算。内核不起定时器：
每秒唤醒一次会让锁屏空闲时也不得安宁；只给累计值、全交给宿主相减又不够，宿主没在读的那些秒（App 在后台、界面没打开）
就没了，图上补不回来。按秒的桶在计数时顺手记，两头都顾到。

- **总量**：`Stats` 的 `upload` / `download`，这次运行一共的字节，口径同第 3 节（客户端这一侧）。两个全局的原子计数，
  每条连接计数时顺手加；不属于哪条连接的也加进来：共用通道的 UDP 回包、TUN 的 `system-dns` 查询和应答。
  所以总速度**不等于**活跃连接的速度相加（还有两次读数之间已经关了的连接），也不应该相加。
- **按秒的流水账**（`tunnel/history.rs`）：总量的入口（`count_upload` / `count_download`）每次计数顺手把字节记进
  "现在这一秒"的桶。秒号从这次运行开始算，用**含设备睡眠的单调时钟**（Apple 的 `CLOCK_MONOTONIC`，Linux 的
  `CLOCK_BOOTTIME`；`Instant` 在 Apple 上睡眠时不走），图的横轴是真实经过的时间，解锁后睡前的流量不会被挤到"刚刚"。
  - **不起定时器**：没流量的秒里没有计数，读出来就是 0——真的是 0，不是缺数据。锁屏空闲时不为它唤醒，锁屏下载照记。
  - 留最近 120 个已经结束的秒，加上正在记的一秒，共 121 个槽（`秒号 % 121`，槽里带秒号，认得出过期的）。几 KB。
  - **已经交给宿主的秒不再变**：读的人在锁里取"现在这一秒"（`to`），并把它记成"定稿到哪"，`to` 之前的秒都已定稿，
    增量游标才成立。
  - **写在同一秒里不拿锁**：转发路径每次读写 socket 都要计数，以前每次拿一把全局锁，回环上 8 条流同时上传时
    锁等待占了明显的一块。现在同一秒的写入只做两次原子加，记进"这一秒"的累加器；秒号变了（每秒一次）或有人读时
    才拿锁把累加器并进环形表。累加器的那一秒还没定稿就并进那一秒，已经定稿就并进现在这一秒，所以定稿的秒不会被改写。
    代价是跨秒那一刻、正好夹在检查秒号和原子加之间的少量字节可能记到下一秒。
  - 不用"每秒记一次累计值的检查点、相邻相减"的写法：认领了新的一秒到读出累计之间被抢占，期间别的线程的流量
    会整段记到前一秒，也没法保证截止之前的秒已经定稿。
- **读取**（`Control::traffic(since)`、`scepter_traffic`、IPC 的 `traffic(since:)`）：回复 `[from, to)` 范围里有流量的秒
  `[秒号, 上行, 下行]`（没列出的是 0），加上现在的累计和连接数。游标是上一次的 `to`，属于 `(run, 流水账)`：
  - `since` 在 `[to - 120, to]` 里：`from = since`，增量，宿主接在后面。同一秒里又读是空的范围。
  - 第一次、游标掉出时间窗、请求带的 run 不是现在这次（扩展检查）：`from = to - 120`（不足就是 0），全量。
    宿主看 `from` 是不是自己的游标：不是就**整个替换**，`from` 之前的不知道，不画成 0。
- **速度**：刚结束的那一秒的字节数（就是字节每秒）。连接中、重新连接期间保留同一次运行的图和累计（速度不再是现在的，
  显示 —）；首页只显示属于现在这次连接（`connectionEpoch`）的读数；确认没在运行、断开后重连（`connectionEpoch` 变了）、
  换了运行才清空重来。隔了 3 秒以上才又读（从后台回来、页面刚出现、读失败过）时，读到新的之前不显示手上的旧速度。
  读失败保留图和游标，下一次读到时把缺的秒补上。
- **每条连接的速度**：App 用相邻两轮第一页的活跃名单（同一时刻取的 `[id, upload, download]`）相减，时间差用连接页的
  `sampled`（`Stats` 的 `uptime_ms` 同一个时钟），不用宿主收到回复的时间：IPC 来回快慢不一，会让速度忽高忽低。
  刚出现的、下行未知的没有速度；翻页时完整行里的字节不拿来当基线。一轮没读到名单时，连接页不再显示上一轮的速度。
- **回到前台不先隐藏。** App 挂起期间 VPN 重启过、系统没通知到时，回到首页会先显示上一次运行的图，等第一次读数核对出
  运行换了再清空（一次请求的来回）。不为这种少见的情况在每次回到前台时先隐藏再显示：那会让最常见的回到前台每次都闪一下。
- **显示**：活跃连接一直显示速度（还没算出来是 —），关闭的显示累计字节，同一行不在两种单位之间来回换；详情页的速度行一直在。
- **流量图**（首页）：每秒一个点，放在这一秒结束的时间（一秒的平均速度这时才知道）。App 留 120 秒、显示 60 秒，
  线是连续的。离开首页、App 在后台期间内核照记，回来时一次补上；离开超过 120 秒拿到全量，直接显示现在的窗口，不快进。
  - **压 1.2 秒播放**（像视频的缓冲）：图的右边缘是 `min(已知的最后一秒, max(第一个点, 估算的内核时间 − 1.2))`，
    按时钟平滑地往左走，不每秒跳一格。新的一秒结束后约 0.1 秒读到，压一秒多一点，线就一直连得到右边缘；读数迟到时
    停在最后一个已知的点上，到了接着走。第一个点到了马上画出来，停在那里等缓冲攒够。右边缘只往前走（换锚、
    从不滚动切到滚动时算出来的可能早一点，就停着等），换了运行、整个替换时从头来。速度数字和累计不压，读到就更新。
    1.2 秒是起始值，按真机上"整秒到读到"的延迟再调。
  - **内核时钟换算**：回复带 `sampled_ms`（和 `to` 同一次取的时间；内核取时间失败或者时间比上次早时不给）。App 把请求
    发出和收到的中间那一刻当成内核的 `sampled_ms`，误差不超过来回耗时的一半；优先留来回快的那次当锚，慢的回复数据
    照用、不改锚（锚旧了 10 秒才换）。换了运行、重置时丢掉。扩展不给这个字段（旧版本）时不滚动，每读到新的一秒走一格。
  - **对准整秒读**：下一次读在"还没拿到的那一秒（`to`）结束之后 50 毫秒"，按拿到的 `to` 算，不按收到的时间
    （回复跨过了整秒时马上补读，不白等一秒）。首页出现、回到前台、隧道连上时马上读（`Poller.poke`）。
  - **纵轴**上下行共用，快升慢降：按显示的一分钟加上还没滚进来的点取最高值（留 15%），高了马上放大，连续 3 秒都
    不到上限的一半才缩回，变化在 0.4 秒里过渡（新的点画出来之前就放大好了）。第一次、整个替换时直接按新窗口定，
    不过渡。没流量时上限 16 KB/s，线贴在底部。
  - **画法**：`TimelineView` + `Canvas` 自己画，只有这张小图按帧刷新（最多 30 帧），而且只刷新到"右边缘到了已知的
    最后一个点、纵轴过渡完"为止，新的读数到了再接着刷：重新连接、读失败时画到那里就停，不空转。用**折线**不用平滑
    曲线：单调三次曲线一段的形状取决于后面那个点，压着时间画时最新的那一段在下一个点到之前就看得见，新点一到就会
    变形；折线每段只由两头的点决定，画出来就不变。减弱动态效果、低电量时不滚动、纵轴不过渡；看不见、不在前台时停。
    只有一个点时画成点。
- 总速度只给首页的实时流量用（所有窗口共用一个 `TrafficFeed`，同一时刻只有一份 `traffic` 请求）；连接页只显示每条连接的速度。

### 7.1 UDP 包走到了哪一步

`Control::stats()` 和 FFI `scepter_stats` 返回同一组字段。下面是 JSON 顶层的 UDP 计数示例，省略了其他字段。
值是本次运行启动以来的累计数（`u64`），没发生过就写 0。换网、关闭 flow、读统计都不清零。各项独立读取，
比较同一实例的两次读数时用差值。收发还没停时，队列里和路上的包会让两端的数暂时对不上。

```json
{
  "udp_socks_received": 1000, "udp_socks_invalid": 0,
  "udp_direct_received": 0, "udp_tproxy_received": 0, "udp_tproxy_invalid": 0, "udp_tun_received": 0, "udp_tun_filtered": 0,
  "udp_mapping_rejects": 0, "udp_flow_rejects": 0, "udp_channel_rejects": 0,
  "udp_mapping_queue_rejects": 120, "udp_mapping_limit_rejects": 0,
  "udp_pending_rejects": 3, "udp_route_denied": 0, "udp_setup_drops": 0,
  "udp_buffer_rejects": 0,
  "udp_channel_sent": 877, "udp_channel_send_failures": 0, "udp_channel_queue_rejects": 0,
  "udp_channel_received": 850, "udp_channel_discarded": 0,
  "udp_outer_sent": 879, "udp_outer_send_failures": 0, "udp_outer_received": 853,
  "udp_wg_decrypt_failures": 0, "udp_wg_filtered": 0, "udp_wg_queue_rejects": 2,
  "udp_hy2_datagram_queue_rejects": 0, "udp_hy2_datagram_pressure_rejects": 0,
  "udp_hy2_datagrams_submitted": 0,
  "udp_hy2_datagram_send_failures": 0, "udp_hy2_datagram_evictions": 0,
  "udp_hy2_datagrams_received": 0, "udp_hy2_session_queue_rejects": 0,
  "udp_reply_queue_rejects": 10, "udp_client_sent": 839, "udp_client_send_failures": 1
}
```

| 环节 | 字段和口径 |
|---|---|
| 入站 | `udp_socks_received`、`udp_direct_received`、`udp_tproxy_received` 在 socket 读到包时记。`udp_socks_received` 含来源不符或包头错误的 `udp_socks_invalid`；`udp_tproxy_invalid` 是 tproxy 入站丢掉的包：没有原目标、被截断、直接发到监听端口，或者回包的源地址不能伪造。`udp_tun_received` 在重组、解析出 UDP 后记，含 system-dns 和因目标不可转发而丢的 `udp_tun_filtered` |
| 映射 | `udp_mapping_rejects` 是新来源拿不到名额，`udp_mapping_queue_rejects` 是已有映射的队列满。`udp_mapping_limit_rejects` 是单个映射的路由并发、flow 数、独占通道数或 DNS 并发达到上限时丢掉的包。`udp_flow_rejects` 是全局 flow 名额满 |
| 路由和建通道 | `udp_pending_rejects` 是 flow 等路由、嗅探或建通道时暂存已满。`udp_route_denied` 按策略拒绝的包数记，含命中已记住的判决，`route_rejects` 仍按判决记。`udp_setup_drops` 是路由或建通道出错丢掉的暂存包，含全局通道满时丢的包。`udp_channel_rejects` 仍按建通道请求记 |
| 预算 | `udp_buffer_rejects` 在 `ByteBudget` 申请失败时记一次，两个方向共用。包含 DNS、ping、嗅探、分片和 detour 的申请。一次失败未必对应一个业务包。`udp_buffer` 是当前占用的字节数 |
| 报文通道 | `udp_channel_sent` 是映射交给通道的包，入队就算。同步失败记 `udp_channel_send_failures`。`udp_channel_queue_rejects` 是流上通道的发送队列满。`udp_channel_received` 是映射收到的有效回包，入回包队列之前记。`udp_channel_discarded` 记通道报告的坏包、可忽略的错误和假 IP 已过期的回包 |
| 隧道外层 | `udp_outer_sent`、`udp_outer_send_failures`、`udp_outer_received` 分别是 WireGuard 和 QUIC 交给 socket 或下一跳成功、失败、从它收到的包。QUIC 等可写后重试不算丢。收包在解密、去混淆前记。包括握手、保活、ACK 和承载 TCP 的包。直连和普通 socks 出站看报文通道一行 |
| WireGuard | `udp_wg_decrypt_failures` 是外层验包、识别对端或解密失败。`udp_wg_filtered` 是解密后源地址不属于该对端或超过 MTU。`udp_wg_queue_rejects` 是按 UDP 端口分发时回包队列满 |
| hysteria2 发送 | 驱动发送队列的字节上限拒绝记 `udp_hy2_datagram_queue_rejects`，[双向过载](hysteria2.md#5-udp)时临时缩短队列的拒绝另记 `udp_hy2_datagram_pressure_rejects`。驱动交给 QUIC 的数量记 `udp_hy2_datagrams_submitted`，其中 QUIC 当场拒收的记 `udp_hy2_datagram_send_failures`。发送缓冲满时挤掉的旧报文逐个记 `udp_hy2_datagram_evictions`。这五项按 datagram 记。一个包拆成多片时，驱动一次拒绝整组，映射只记一次发送失败 |
| hysteria2 接收 | `udp_hy2_datagrams_received` 是 QUIC 交给协议的 datagram 数，含分片。`udp_hy2_session_queue_rejects` 是重组出完整回包后会话队列满 |
| 发回客户端 | `udp_reply_queue_rejects` 是入站会话的回包队列满，含 DNS 应答和拒绝时回的 ICMP。`udp_client_sent` 和 `udp_client_send_failures` 只计 socks、direct、TUN 的 UDP 回包。组包失败、发送错误（含 WouldBlock）、短写都算失败。TUN 任一片失败，原包只记一次。托管模式交给设备之后宿主整批写失败另看 `packet_flow.write_failures` |

**不能把各列直接相加。** 同一个包可以在两层留下记录。例如驱动拒绝新 datagram 时，映射也会看到发送失败。
队列关闭和队列满分开处理，正常关连接、换网时清空的包不算队列满。共用通道分不清回包属于哪个 flow，包数按实例汇总，连接表的字节口径仍见第 3 节。

单一来源的 UDP 回显可以这样核对。发送端成功发包数减去入站收包数，是进入用户态之前的差额。
入站到 `udp_channel_sent` 之间先查映射、暂存、预算和通道失败。再对照回显端实际收发数、隧道计数和 `udp_channel_received`。
最后对照回包队列、`udp_client_sent` 和客户端实收。外层包数和 UDP 载荷包数单位不同，仅凭两者相减无法定位系统缓冲或对端的丢包。

## 8. 上限

- 活跃记录跟着连接走，个数受 `limits` 的 TCP 连接数和 UDP flow 数限制，每条几百字节。
- 最近关闭的留 4096 条（iOS 256 条；`limits` 里的 `connection_history`，不开放配置）；每条的错误文本最长 256 字节，`resolved` 最多 8 个地址，规则名字最长 120 字节。
- 日志缓冲见第 5 节。

## 9. 以后

比 120 秒更长的流量历史、DNS 查询历史、进程归属、
共用通道的下行（要的话可以按通道显示"这个通道收到了多少"，不分到 flow）。
