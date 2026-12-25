# Scepter Control API

运行中的内核对外的管理接口：面板、脚本、别的程序经它查看和控制这一次运行。HTTP/1.1 + JSON，实时数据用 SSE。
这是 Scepter 自己的长期公共接口，有自己的资源模型和约定，不和别的代理软件的面板接口兼容。

三个目标，按优先级：

1. **语义清晰**：接口说的是内核里真实存在的东西（这一次运行、分组、连接、流量），不为了面板合成不存在的对象；
   不知道的不写 0，受理不等于完成（同 [connections.md](connections.md) 的两条红线）。
2. **版本稳定**：`/v1` 下只做兼容的增加；客户端按约定忽略不认识的字段和事件（第 8 节）。
3. **资源可控**：开着接口不影响转发；每个客户端占的内存有上限，慢客户端只拖慢自己（第 7 节）。

契约的机器可读版本：[../control-api/v1.openapi.yaml](../control-api/v1.openapi.yaml)。实现在 `src/api/`。

---

## 1. 范围

| 资源 | 读 | 写 |
|---|---|---|
| 运行（`runtime`） | 版本、这一次运行的身份、能力 | 重载配置 |
| 出站模式（`mode`） | 现在的模式、两个强制模式的目标 | 切换 |
| 分组（`groups`） | 成员、健康状态、现在的选择、手动测试的进度 | selector 手动切换；立即测一轮 |
| 连接（`connections`） | 按游标读变化；按 ID 问计数 | 关闭一条、关闭全部 |
| 远程规则集（`rule-sets`） | 内容多大、什么时候更新的、上次失败的原因 | 更新一份或全部 |
| 流量（`traffic`） | 按秒的流水账（最近 120 秒）、累计 | — |
| 统计（`stats`） | 资源占用和各环节的计数 | — |
| 日志（`logs`） | 按游标读最近的日志 | — |
| 事件（`events`） | 上面这些的实时变化（SSE） | — |

v1 不做（以后各自单独设计，不在 v1 里留半成品）：

- 读写配置的内容；重启、停止内核。重载只让内核重读它自己的那份文件，不收内容。
- 规则列表、DNS 查询、清缓存。
- TLS。要经过不可信的网络时放在反向代理或隧道后面（第 3 节）。
- 条件写（`If-Match`）。以后加可选的条件写是兼容的；现在带了条件的写请求明确拒绝，不当成没带（4.5）。
- WebSocket、gRPC。命令是普通 HTTP 请求，高频数据只有服务端发向客户端一个方向，SSE 够用。

## 2. 分层

```
main.rs（CLI 外壳）
  ├─ 日志：stdout + LogBuffer（开了接口才装）
  ├─ api::Server::bind(control-api 配置, LogBuffer)        ← 在启动内核之前：地址被占用时启动失败
  ├─ Instance::start → server.started(instance.control())
  └─ 退出：server.stopped() → instance.stop() → server.shutdown()

src/api/（内核库里的一个模块，只依赖 Control 和 LogBuffer 这两个公开接口）
  ├─ http.rs     HTTP/1.1：读请求、写响应、分块输出
  ├─ server.rs   监听、连接的名额、鉴权、CORS、路由和各端点
  ├─ model.rs    对外的 JSON
  ├─ pages.rs    按游标读的三样（连接、流量、日志），请求和事件流共用
  ├─ run.rs      "这一次运行"：身份、手动测试的进度、分组的共享快照
  └─ events.rs   SSE
```

- **接口不碰内核内部**：只通过 [`Control`](../../src/control.rs) 读写。为它加了两个调用：`Control::changes()`（策略状态变了的通知，6.4）
  和 `Control::connection_counters()`（按 ID 问计数，5.4）。
- **对外模型单独定义**（`model.rs`）。FFI 的 JSON（`ConnectionInfo` 的 camelCase 等）是 App 和扩展之间的私有格式，两边一起发版；
  Control API 的模型是公共契约，字段改名要等 `/v2`。两份各自演化，不共用 `Serialize`。
- **HTTP 自己实现**，不引入 HTTP 框架，请求头用已有的 `httparse` 解析。理由同 DoH、ws：依赖少，各种上限、超时自己说了算。
  服务端这一侧 HTTP/1.1 要求的都做（origin-form 和 absolute-form、`Content-Length` 或分块的请求体、keep-alive 和管道化、
  `Expect: 100-continue`、HEAD、正好一个 `Host`）；不做的明确拒绝（HTTP/1.0、`chunked` 以外的传输编码）。
  请求体一定读完才处理；任何一步不合法都回一个状态然后关连接。
- 没被引用时整个模块被链接器去掉：FFI 不用它，Network Extension 的体积不变。Apple 上 App 和扩展继续走 IPC（[app-ipc.md](app-ipc.md)）。
- **服务跟着进程，不跟着 `Instance`**：没有运行中的内核时（启动中、停止中）接口照样回答，要内核的端点回 `503 not_running`。
  以后有重载时，换一次运行不断开监听，开着的事件流收到新的 `hello`。

## 3. 配置

```yaml
control-api:
  listen: 127.0.0.1:9090          # 或者 unix:/run/scepter/control.sock
  secret: "一段足够长的随机字符串"   # Bearer 令牌
  allowed-origins: []             # 允许跨域访问的网页来源，如 https://panel.example
  allow-plaintext: false          # 回环以外的地址上用明文 HTTP 监听
```

- 没有 `control-api` 就不监听（默认关）。
- `listen`：TCP 地址，或者 `unix:` 加绝对路径（Unix 上）。
- `secret`：16 到 512 字节，看得见的 ASCII。**TCP 监听必须写，回环也是**（本机别的用户和程序也连得上回环地址）。
  Unix socket 可以不写：socket 文件建成 0600，只有属主能连。它在配置的机密字段里（错误、调试输出不带出原值）。
- `allow-plaintext`：接口没有 TLS。监听地址不是回环时，同一个网络里的人能看到令牌，拿到就一直能用，直到换掉。
  所以默认不让；在自己的局域网里用（浏览器直接打开路由器上的面板）要明确写 `true`，启动时还会记一条警告。
- `allowed-origins`：`scheme://host[:port]`，精确匹配，没有通配（4.2）。
- Unix socket 的路径上已经有东西时：不是 socket 报错、不动它；是 socket 而且有人在听，报在用；连它被明确拒绝
  （没有人在听）才当成上次没清掉的删掉——连不上还有别的原因（没权限），那些报错、不删。停止时删掉，
  但只删绑定时的那个文件（记着设备号和 inode）：运行期间路径被换成了别的东西就不动。
- 托管模式（App 把内核当库）不起这个服务：配置照样检查，然后忽略并记一条 warn——同一份配置可以在路由器和手机上用。
- 接口的监听地址并入拨号器的防回连列表（和入站的监听地址一样）：代理的客户端不能经 direct 出站连到管理接口上。
- 分组、节点的 tag 不能是空的，也不能是 `.`、`..`：它们要放进路径（4.1）。

## 4. HTTP 约定

### 4.1 基本

- 前缀 `/v1`。请求、响应体是 UTF-8 的 JSON，字段名 `snake_case`。响应都带 `Cache-Control: no-store`。
- **没有的值写 `null`，不省略字段。** 客户端不用区分"没有"和"这个版本没有这个字段"以外的第三种情况。
- **会一直涨的量是十进制字符串**：累计字节、累计次数、日志序号。客户端按 64 位整数读（10 Gbit/s 跑 83 天就超过 2^53，
  JSON 数字在很多客户端里是双精度）。**瞬时量、时间、延迟、一秒里的字节是数字。**
- 时间：墙钟是 Unix 毫秒（`*_at`，只用来显示）；单调时间是这次运行开始后的毫秒（`*_ms`），算速度用它的差。
- **ID 和游标是不透明的字符串**，客户端不解析、只原样带回。分组、成员有 `id` 和 `tag`：`tag` 给人看，`id` 用来定位
  （现在两者相同；以后来自 provider 的是 `provider/tag`，[providers.md](providers.md) 第 5 节）。
- 路径里的 `id` 按 UTF-8 百分号编码（`/` 编码成 `%2F`）。
- 写请求的请求体是 `application/json`；不认识的字段回 `400`（不悄悄忽略：写的人以为生效了）。没有参数的 POST 可以不带请求体。

### 4.2 鉴权和浏览器

- 配了 `secret`：每个请求带 `Authorization: Bearer <secret>`，比较用定长时间。不对、没带回 `401 unauthorized`，回完关连接。
  一个令牌就是全部权限，包括读日志（日志里有地址、域名）。
- **令牌不进 URL**（会进日志、历史记录）。浏览器里 `EventSource` 不能带头，用 `fetch` 读流。
- **不做 Host 白名单，也不按 Origin 拦请求。** TCP 上每个请求都要令牌，令牌不是浏览器会自动带上的东西（不像 Cookie）：
  DNS rebinding、跨站请求都拿不到它，发不出带令牌的请求；Unix socket 浏览器连不上。
- CORS：请求的 `Origin` 在 `allowed-origins` 里才回 `Access-Control-Allow-Origin`（写具体来源，带 `Vary: Origin`）。
  预检（带 `Access-Control-Request-Method` 的 `OPTIONS`）不要求令牌（浏览器不让带）：来源在名单里回 204 和允许的方法、请求头
  （`Authorization`、`Content-Type`、`Last-Event-ID`、`Scepter-Run`），不在回 `403 forbidden_origin`。

### 4.3 错误

`application/problem+json`（RFC 9457）。`code` 是稳定的机器可读的标识，`detail` 给人看（中文，可能变）：

```json
{ "type": "about:blank", "title": "Conflict", "status": 409, "code": "stale_run", "detail": "…" }
```

| 状态 | `code` | 含义 |
|---|---|---|
| 400 | `invalid_request` | 请求格式不对（HTTP、JSON、参数） |
| 400 | `precondition_unsupported` | 带了 `If-Match` 等条件的写请求（4.5） |
| 401 | `unauthorized` | 没带令牌或不对 |
| 403 | `forbidden_origin` | 预检的来源不在名单里 |
| 404 | `not_found` | 路径里的分组、成员、活跃的连接不存在，或者没有这个路径；没有日志缓冲 |
| 405 | `method_not_allowed` | 带 `Allow` |
| 409 | `stale_run` | `Scepter-Run` 指的运行不是现在这一次（4.4） |
| 409 | `not_selectable` | 分组不是 selector |
| 409 | `restart_required` | 重载：改动里有要重启才能生效的，`detail` 列出是哪几项 |
| 409 | `reload_failed` | 重载：配置读不了、有错、规则集下载不了，或者这个实例不能重载，`detail` 是原因 |
| 415 | `unsupported_media_type` | 请求体不是 JSON |
| 422 | `invalid_member` | 切换时请求体里的成员不是这个分组的直接成员 |
| 429 | `too_many_streams` | 事件流满了（第 7 节） |
| 503 | `not_running` | 现在没有运行中的内核 |
| 503 | `too_many_connections` | 连接满了 |

HTTP 层的拒绝（请求头太长 431、请求体太长 413、不支持的传输编码 501、HTTP/1.0 505）的 `code` 都是 `invalid_request`。
客户端按 `code` 分支，不解析 `detail`。以后可以加新的 `code`，不认识的按状态码的类别处理。

### 4.4 运行身份

一次运行（`Instance` 从启动或者上一次重载，到停止或者下一次重载）有一个 `run_id`，进程有一个 `process_id`（都是随机的不透明字符串）。
连接、流量的游标只在一次运行里有意义；日志缓冲属于进程，它的游标跟着 `process_id`。

- 带运行状态的响应都有 `run_id`。客户端发现它变了，丢掉手上这次运行的所有东西。
- **连接的 ID 里带着运行**：内核重启后连接从头编号，旧面板拿旧 ID 来关，在新的运行里找不到（`404`），不会关错。
- **游标里也带着它属于谁**：拿别的运行的游标来读，不会被当成这次运行里的一个位置，而是从头读，并在结果里说明（`reset`）。
- 请求可以带 `Scepter-Run: <run_id>` 头，表示"我以为的是这一次运行"：对不上回 `409 stale_run`，不执行。
  **不带就是"执行时的当前运行"**——按 tag 切分组、切模式在脚本里一行 `curl` 就能用。面板应该每次都带。
- 不把运行放进路径：没有可以访问的历史运行，路径里多一段只让每个调用都要先查一次。

### 4.5 并发的写

切换分组、切模式都是"把它设成 X"：幂等，最后写的赢，不比较版本。两个面板同时切到不同成员，各自都成功，随后都从事件流里
看到最后的结果。带了 `If-Match`、`If-None-Match`、`If-Unmodified-Since` 的写请求回 `400 precondition_unsupported`：
不能当成没带来执行，那样客户端会以为防住了覆盖。

## 5. 资源

### 5.1 `GET /v1/runtime`

```json
{ "api_version": "1.3", "scepter_version": "0.1.0", "process_id": "9a3b89b844772d86",
  "run_id": "0c695e43406c56b5", "started_at": 1797676530661, "uptime_ms": 1405, "features": ["rule-sets", "logs"] }
```

- `api_version`：`主.次`，次版本只随兼容的增加而增加。
- `features`：这个进程上可选的能力：`rule-sets`（1.3，能看、更新规则集，总是有），`logs`（宿主装了日志缓冲）。
- 没有运行中的内核时 `run_id`、`started_at`、`uptime_ms` 是 `null`，这个端点仍然 200。

#### `POST /v1/reload`

重读配置文件并换上（[reload.md](reload.md)），做完才回复：成功是 200 和上面的 `runtime`，里面是**新的** `run_id`；开着的事件流收到
`stopped` 和新的 `hello`。失败是 409，什么都没变。没有请求体。可能要等下载新加的远程规则集；断开连接不会取消已经开始的重载。

连接表和流量跨过重载接着记，但客户端照运行身份的规矩从头读一遍。

### 5.2 模式

切换（这里和 5.3 的选择）**会保存**，下次启动恢复（[storage.md](storage.md)）。两个 PUT 的响应在状态之外多一个 `persistence`，说这一次保存了没有：

| `status` | 含义 |
|---|---|
| `saved` | 保存好了 |
| `failed` | 这次运行已经生效，没能保存，下次启动会回到旧的；`error` 是原因 |
| `disabled` | 这个实例只有配置文本，没有地方保存 |

响应里的状态是这一次切换的结果；回复之前别人又切走了，由事件流告诉客户端。
没能保存仍然是 `200`：回 5xx 的话客户端会以为没有切换，而流量已经走新的了。它只说这一次命令，GET 和事件流里没有。
要等保存完才回复（通常几毫秒，锁被占着时最多 2 秒，几次切换同时来要排队）；这期间客户端断开，切换和保存照样做完。内核在停、还没切换的回 `503 not_running`。

`GET /v1/mode` → `{ "run_id", "mode": "rule" | "global" | "direct", "global_target", "direct_target" }`。

`PUT /v1/mode`，请求体 `{ "mode": "global" }`，响应是 GET 的加上 `persistence`。之后路由的连接用新模式，已有的不受影响（[mode.md](mode.md)）。

### 5.3 分组

`GET /v1/groups` → `{ "run_id", "groups": [Group…] }`，按配置里的顺序。`GET /v1/groups/{id}` → `{ "run_id", "group": Group }`。

```json
{
  "id": "proxy", "tag": "proxy", "type": "selector", "selected": "hk",
  "members": [
    { "id": "hk", "tag": "hk", "type": "trojan", "state": "up", "delay_ms": 83, "error": null,
      "probe": { "requested": "1", "completed": "1", "last_result": "completed" } },
    { "id": "auto", "tag": "auto", "type": "url-test", "state": "down", "delay_ms": null, "error": "超时", "probe": null },
    { "id": "jp", "tag": "jp", "type": "trojan", "state": "unknown", "delay_ms": null, "error": null, "probe": null }
  ],
  "probe": { "requested": "1", "completed": "1", "last_result": "completed" },
  "ui": { "hidden": false }
}
```

- 成员的状态是**在这个分组看来的**（按这个分组的测试条件）：同一个节点在两个分组里可以不一样。
- `selected` 是成员的 `id`：selector 是手动选的；url-test、fallback 是自动算出来的；**load-balance 是 `null`**
  （没有"选中的那一个"，下一次用谁每拨一次就变）。
- `ui`：配置里写了才有（[groups.md](groups.md) 2.1），否则 `null`。
- 分组的集合在一次运行里不变（配置决定）。响应的大小由配置决定，不分页。

`PUT /v1/groups/{id}/selection`，请求体 `{ "member": "<成员的 id>" }`，响应是 `GET /v1/groups/{id}` 的加上 `persistence`。只对 selector；
之后的连接用新选择，已有的不受影响。

`POST /v1/groups/{id}/probe`：立即测一轮这个分组的直接成员。**马上回 `202`**，响应同 `GET /v1/groups/{id}`；进度在分组的 `probe` 里：

- `requested`、`completed`：经这个接口发起的测试，要了几轮、结束了几轮（调度器自己定时测的不算）。`requested > completed` 是正在测。
- 正在测时再 POST 并进这一轮，`requested` 不变。
- `last_result`：最近结束的那一轮是 `completed`（测完了，选择已经按新结果算过）还是 `interrupted`（内核在停）。
- 调用方记下响应里的 `requested`，等 `completed` 追上它：看事件流里的 `group` 事件（进度变了一定有一帧，即使结果和上次一样），
  或者轮询 `GET /v1/groups/{id}`。
- 内核受理了才加 `requested`；没受理（在停了）回 `503 not_running`，进度不变。
- `202` 里的 `probe` 是**受理那一刻**的进度（成员是现在的样子）：这一轮很快结束、别人紧接着又发起一轮时，
  调用方拿到的仍是自己这一轮的编号，不会去等别人的。

`POST /v1/groups/{id}/members/{member}/probe`（1.1）：只测这一个直接成员，按这个分组的测试条件。受理、响应、计数的约定同上，
进度在这个成员的 `probe` 里，和分组的各算各的；这次运行里没单独测过是 `null`。成员不存在回 `404`。
分组正在测一轮时，它的结果也马上看得到，自动分组的选择仍等那一轮测完；
成员是分组、测的期间换了选中的节点时，不显示原来那个节点的结果（[groups.md](groups.md) 6.3）。
用新路径而不是在上面那个里加参数：旧内核不认识参数，会当成测整组；不认识路径则回 `404`。
客户端看成员有没有 `probe` 字段就知道支不支持。

不让请求等到测完：一轮可能超过两分钟（成员多、超时长），HTTP 请求超时了又撤不回这一轮。也不做成带 ID 的任务资源：
任务要有保留期、要清理，而这里的状态每个分组、每个单独测过的成员只有两个数。

### 5.4 连接

`GET /v1/connections?cursor=<游标>&limit=<1..=256，默认 64>`

```json
{ "run_id": "0c69…", "reset": false, "connections": [Connection…],
  "next": "0c69….1532.0", "more": false, "gap": false, "sampled_ms": 532000 }
```

- 第一次不带 `cursor`，之后带上一次的 `next`。返回这之后打开、更新（路由完了、连上了）、关闭了的记录，各自最新的样子，
  按变化的先后。`more` 时马上再读。
- `reset: true`：这一页是从头读的——客户端**丢掉手上的表**，从这一页重建。出现在：没带游标；游标不是这次运行的；
  客户端落后太多，它手上某条连接的关闭记录可能已经被挤掉了（关闭记录只留最近的 4096 条）。
  重建要翻好几页时，游标里记着这一轮开始时表的序号：只有**这一轮开始之后才关闭**的记录被挤掉才再从头来。
  开始之前就关了的接着被挤掉是常态（历史满了以后每关一条就挤一条），和已经交出去的行无关，不算。
- `gap: true`：更早的关闭记录不全（只影响"最近关闭的"历史，活跃的连接不受影响）。
- 一页最多 `limit` 行、256 KiB。**字节增长不算变化**：活跃连接的 `upload` / `download` 是这一行上次变化时的读数，
  要现在的数用下面的 `counters`。

```json
{
  "id": "0c695e43406c56b5-17", "network": "tcp", "inbound": "socks-in",
  "source": "192.168.1.5:51234", "destination": "example.com:443", "echo_id": null,
  "domain": null, "domain_source": null, "override": null,
  "resolved": { "ips": ["1.2.3.4"], "server": "local" },
  "rule": "#3 domain-suffix", "chain": ["proxy", "hk"], "via": [],
  "upload": "5120", "download": "88211",
  "started_at": 1797000000000, "phase": "active", "ended_at": null, "reason": null, "error": null
}
```

字段含义同 [connections.md](connections.md) 第 2 节。`download` 为 `null` 是没法按这条算（共用通道的 UDP），不是 0。
`phase`：`connecting` / `active` / `closed`；`reason`：`done`、`error`、`closed`、`idle`、`network-changed`、`reloaded`、`stopped`、`rejected`。

`GET /v1/connections/counters?ids=<id>,<id>,…`（最多 64 个）

```json
{ "run_id": "0c69…", "sampled_ms": 532480,
  "counters": [{ "id": "0c69…-17", "upload": "5120", "download": "90112" }],
  "inactive": ["0c69…-9"] }
```

这些连接此刻的计数。面板只问屏幕上看得见的行，两次读数的差除以 `sampled_ms` 的差就是速度。已经关了的、不认识的 ID 在 `inactive` 里
（关了的连接的最终计数在它的关闭记录里）。不提供"所有活跃连接的计数"：桌面上连接数没有小的上限，那样一次读取的开销不可控。

`DELETE /v1/connections/{id}`：请求关闭。`202`，`{ "run_id", "accepted": true }`；不活跃（或者不是这次运行的）回 `404`。
受理不等于已经关闭，结束后出现在变化里（`reason: "closed"`）。

`POST /v1/connections/close-all`：请求关闭现在所有的连接。`202`，`{ "run_id", "accepted_count": 37 }`。
用 POST 不用 `DELETE /v1/connections`：DELETE 是幂等的，中间的代理、客户端库可以自动重试，重试会波及之后新建的连接。

### 5.5 流量和统计

`GET /v1/traffic?cursor=<游标>`

```json
{ "run_id": "0c69…", "reset": false, "from": 530, "to": 532, "buckets": [[530, 1200, 88000], [531, 0, 4096]],
  "next": "0c69….532", "sampled_ms": 532480, "upload": "123456789", "download": "987654321", "connections": 42 }
```

契约同 [connections.md](connections.md) 第 7 节：`[from, to)` 是已经结束的秒（这次运行开始后的秒号），`buckets` 是其中有流量的
`[秒号, 上行字节, 下行字节]`，没列出来的秒是 0。`reset: true` 是时间窗（最近 120 秒）的全量：整个替换，`from` 之前不知道，不能画成 0。
`upload` / `download` 是这次运行的累计；`connections` 是现在的 TCP 连接数加 UDP flow 数。

`GET /v1/stats`：资源占用（数字：`tasks`、`tcp_connections`、`udp_mappings`、`udp_flows`、`udp_channels`、`udp_buffer_bytes`、
`dns_inflight`、`dns_cache_entries`、`fake_ip_entries`、`reverse_mapping_entries`、`uptime_ms`）和累计（字符串：`upload`、`download`）。
诊断用的累计计数在 `counters` 里（`{ "udp_socks_received": "12", … }`）：这些随实现增减，名字是给人排查问题用的，**不在稳定性承诺里**。

### 5.6 日志

`GET /v1/logs?cursor=<游标>&limit=<1..=500，默认 200>&level=<error|warn|info|debug|trace>`

```json
{ "process_id": "9a3b…", "reset": false,
  "records": [{ "seq": "918", "time_at": 1797000000000, "level": "info", "message": "…" }],
  "next": "9a3b….918", "more": false, "gap": false }
```

- 日志缓冲属于进程，不属于运行（没有运行中的内核也能读）。
- `level` 是最低级别（`warn` 给 `warn` 和 `error`），默认全部；能不能看到 `debug` 还取决于进程的日志级别（`RUST_LOG`）。
- `limit` 是扫过的条数：过滤掉的也算读过，游标照样前进，所以可能 `records` 是空的而 `more` 是真。
- `gap: true`：游标之后有日志已经被挤出缓冲。
- 宿主没装日志缓冲（`features` 里没有 `logs`）时 `404 not_found`。

### 5.7 远程规则集（1.3）

`GET /v1/rule-sets`：配置里写了 `url` 的规则集，按书写顺序（[rule-set.md](rule-set.md) 第 7 节）。

```json
{ "run_id": "0c69…", "rule_sets": [
  { "id": "geosite:cn", "tag": "geosite:cn", "url": "https://assets.oxio.uno/geosite/cn.list", "detour": null,
    "interval_seconds": 86400, "size_bytes": 2495067, "entries": 110000,
    "checked_at": 1796530000000, "next_update_at": 1796616400000, "updating": false, "error": null } ] }
```

- `url` 去掉了查询串（里面可能有 token）。`checked_at` 是上次确认内容是最新的时间，内容没变也算。
- `error` 是上一次更新失败的原因，成功后变回 `null`；失败时原来的内容照样在用，`next_update_at` 是自动重试的时间。

`POST /v1/rule-sets/update`，请求体 `{ "id": "<规则集的 id>" }`，没有请求体是全部。**马上回 `202`**，响应同上，进度和结果看事件流的 `rule-sets` 或者再读一次。
更新好马上生效，只影响之后的连接，`run_id` 不变。正在更新的不重复做。没有这一份回 `404`。
id 放在请求体里而不是路径里：tag 可以是 `.`、`..`，浏览器会把它们从路径里规整掉。

## 6. 事件流（SSE）

`GET /v1/events?topics=mode,groups,rule-sets,traffic,connections,logs`（`topics` 必须写；日志的级别用 `log_level`）

一条流订阅若干个主题。浏览器对同一个来源的 HTTP/1.1 连接数有限（6 条），所以是一条流多个主题，不是每个资源一条流。

### 6.1 模型：同步状态，不是事件日志

服务端**不给订阅者排队**。每个主题在一条流上只有一个游标（或者"发到了哪个版本"），事件是到点了从内核里现读出来的：

```
循环：
  到点的主题各发一帧：从它的游标读一页 → 写出去（等写完）→ 游标前进
  等（最早的下一个点 | 策略变了的通知 | 运行换了 | 客户端走了）
```

- 写不出去（客户端慢）时循环停在写上，不读、不攒。恢复后从游标接着读；落后太多的主题按自己的规矩重来（`reset`）。
  **每条流占的内存是常数**，和它多慢、内核多忙都无关。
- 所以事件没有"丢"，只有"合并"：分组一秒里变了三次，慢的客户端只看到最后的样子。
- 一圈里每个主题最多一帧：一个主题积压了（`more`）不会饿着别的。
- 第一次连接、断线续传、落后追赶走的是同一条路。

### 6.2 事件

每一帧：`event: <名字>`、`id: <续传标记>`、`data: <一行 JSON>`。

| 事件 | 什么时候发 | `data` |
|---|---|---|
| `hello` | 流开始；运行换了（开始、结束） | `{ "api_version", "process_id", "run_id" \| null, "topics" }` |
| `mode` | 每次 `hello` 之后一次；之后变了才发 | 同 `GET /v1/mode` |
| `group` | 每次 `hello` 之后每个分组一帧；之后哪个分组变了发哪个 | `{ "run_id", "group": Group }` |
| `rule-sets` | 每次 `hello` 之后一次；之后有哪份变了（开始更新、成功、失败）就发整份 | 同 `GET /v1/rule-sets` |
| `traffic` | 每秒一帧，对准内核的整秒 | 同 `GET /v1/traffic` |
| `connections` | 有变化时，最快每秒一次；`more` 时接着发 | 同 `GET /v1/connections` |
| `logs` | 有新日志时，最快每 500 ms 一次 | 同 `GET /v1/logs` |
| `stopped` | 这一次运行结束 | `{ "run_id" }`。之后是一个 `run_id` 为 `null` 的 `hello`，流保持着 |

- **每个主题自己说明是不是接着上一帧**：`traffic`、`connections`、`logs` 的 `reset: true` 表示"丢掉这个主题此前的状态，从这一帧重建"。
  `mode`、`group`、`rule-sets` 每一帧都是全量，直接覆盖。`hello` 本身不要求清空什么；`run_id` 变了时，随后的 `connections`、`traffic`
  的第一帧自然是 `reset`。
- `group` 的"变了"包括：选择、成员的状态和延迟、`probe` 的进度。一个分组一帧，帧的大小以单个分组为界。
  成员状态因为过期变成 `unknown` 这类没有通知的变化，最多晚 10 秒看到。
- `connections` 不带活跃连接的实时计数（5.4），面板对看得见的行另外问 `counters`。
- `logs` 主题不依赖运行：没有运行中的内核时照样发。
- 15 秒没有事件就发一行注释（`: keepalive`）：中间的代理不断开，服务端也能发现死掉的连接。
- 以后加主题、加事件不算破坏兼容：客户端忽略不认识的 `event`。

### 6.3 续传

`id` 是这条流上各主题**已经写出去**的位置合起来的不透明字符串（带着它们属于哪个进程、哪次运行）。客户端完整处理了一帧之后记下它的 `id`，
重连时放在 `Last-Event-ID` 里：

- `mode`、`groups`、`rule-sets` 照样全量重发（它们是状态，不是流水）。
- `connections`、`traffic`：标记里的运行还是现在这一次就接着读，否则从头（`reset`）。
- `logs`：标记里的进程是现在这个、过滤的级别也没换就接着读，否则从头。
- 标记最长 256 字节；解不开的当没有。

接着读不保证"什么都没漏"：断开太久，连接的关闭记录、日志被挤掉了，照 5.4、5.6 的规矩报 `reset` / `gap`。

### 6.4 变化从哪知道

- `mode`、`group`、`rule-sets`：`Control::changes()` 是一个只发"变了"的通知（`tokio::sync::watch`），内核在四个地方发：手动切换分组、
  切模式、调度器按新的测试结果重新算过选择并发布、规则集的更新有了进展。都不在转发路径上。没有订阅者时只是换一次值。
- 分组的**共享快照**（`GroupsHub`）：所有看着分组的流共用一份。谁被叫醒谁来对一下——有通知，或者离上次超过 5 秒
  （状态过期不通知）——重读 `Control::groups()`，逐个分组和上一份比，不一样的版本加一。每条流只记"发到了哪个版本"。
- `connections`、`logs`：**不逐条通知**（连接每开一条、关一条都去叫醒所有订阅者，开销落在转发路径上）。有订阅的流自己每秒
  读一次连接页、每 500 ms 读一次日志页；连接表按变化的序号建了索引，没有新变化时一次读取是 O(log n)。
- `traffic`：读数里的 `sampled_ms` 说明这一秒已经过了多少，下一次对准下一秒刚结束的时候读。

## 7. 资源上限

固定的常数，不做成配置（要调的人现在没有；以后加配置是兼容的）：

| 项 | 上限 | 超了怎么办 |
|---|---|---|
| 还没发过带令牌请求的连接 | 16 | 新来的把等得最久的那条挤掉 |
| 发过带令牌请求的连接（含事件流） | 48 | `503 too_many_connections` |
| 同时的事件流 | 16 | `429 too_many_streams` |
| 请求头 | 8 KiB、64 个头 | `431` |
| 请求体 | 64 KiB | `413` |
| 新连接的每个请求（发过带令牌的请求之前） | 5 秒发完 | 关连接 |
| 之后的请求 | 10 秒发完；keep-alive 空闲 60 秒 | 关连接 |
| 写一个响应、一个事件 | 10 秒 | 关连接（这么慢的客户端重连、续传） |
| 连接的一页、日志的一页 | 256 KiB（另有行数上限） | 截短，`more` |
| 一次问计数 | 64 个 ID | `400` |

- **不带令牌的人占不住名额**：新连接的名额和正式的分开，满了挤最早的（正常的客户端连上就发请求，等着不发的才会排到最前）。
  已经发过带令牌请求的连接不会被挤掉。
- **先占名额再执行**：带令牌的请求先在一把锁里从新连接换到正式的名额，换不到（满了、已经被挤掉）就不执行，
  不会出现"写操作做了，客户端却收到 503"。
- 每条连接一个任务，都登记在服务自己的 `TaskTracker` 上，不留后台任务。停止分两步：先不再接受连接，等着下一个请求的
  连接关掉、手上的请求回完、事件流写完最后一块正常结束；2 秒还没收完的直接断开。
- 日志页、连接页的 256 KiB 按**编码后**的长度算（控制字符编码后会变长）。
- 请求处理只读写内存（切换要写盘，放在阻塞线程上），不在锁里编码：连接页先在表锁里取出这一页的行，出了锁再逐行编码、按字节截。
- **连接表的读取是 O(log n + 页长)**：活跃记录按"最后一次变化的序号"建了有序索引，和按关闭先后排着的关闭记录两路归并，
  只走这一页要的那几条。桌面上 UDP flow 默认不限量，不能每次读都扫整张表。
- 不做每个来源的限频：没有令牌的请求在比较令牌那一步就结束了，暴力猜 16 字节以上的随机令牌没有意义；有令牌的就是管理员。

## 8. 版本和兼容

`/v1` 下承诺：

- 不删除、不改名已有的路径、字段、事件、`code`；不改已有字段的类型和含义。
- 可以加：新路径、新的可选参数、响应里的新字段、新事件、新主题、新 `code`、枚举的新取值（`type`、`reason`、`phase`、`state`…）。
  **客户端必须忽略不认识的字段和事件，对不认识的枚举值有兜底。** 这是契约的一部分。
- 不在承诺里：`stats.counters` 里的名字、`detail` 的文字、日志的文字、ID 和游标的写法（不透明）、第 7 节的数值。
- 破坏兼容的改动走 `/v2`，`/v1` 至少并存一个大版本。

## 9. 测试

- `src/api/http.rs`：请求的解析和各种拒绝、管道化、分块请求体、absolute-form、`Expect`、HEAD、响应和分块输出的格式。
- `src/api/pages.rs`、`events.rs`：游标的写法、什么时候从头再读、续传标记。
- `src/config/control.rs`：监听地址、令牌、来源名单的检查。
- `tests/control_api.rs`：一个真的实例加接口，端到端——鉴权和 CORS；各端点和各种拒绝；切换后新连接走新成员；测一轮；
  连接的游标、计数、关闭；流量、统计、日志；事件流各主题的第一份、变化、续传、运行结束；名额；Unix socket。
