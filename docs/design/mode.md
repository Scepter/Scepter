# 出站模式：规则 / 全局 / 直连

一个运行中的内核有一个**出站模式**，App 上一键切换：

| 模式 | 普通转发走哪 |
|---|---|
| `rule`（默认） | 按路由规则，和以前一样 |
| `global` | 全部交给 `route.global`（默认就是 `route.final`） |
| `direct` | 全部交给 `route.direct`（一个 direct 节点） |

模式把**交给出站、拒绝**这两种终点换成模式的出站，不改变 DNS 劫持、目标改写和规则的先后顺序（第 2 节）。

## 1. 参考实现怎么做

| 实现 | 做法 | 取舍 |
|---|---|---|
| mihomo、clash-rs | 分派时看模式：`direct` 直接用 `DIRECT`，`global` 用叫 `GLOBAL` 的 selector（配置里可以自己定义，没写时合成一个，成员是所有出站），只有 `rule` 走规则 | 简单，但规则表整个被跳过；它们的 DNS 劫持在规则之外（TUN 的 `dns-hijack`），跳过规则不影响 DNS。`GLOBAL` 是特殊名字，分组规划、预览、保存都得认识它 |
| sing-box | 模式是规则里的一个条件（`clash_mode: global`），路由和 DNS 规则都能用；默认值 `clash_api.default_mode`，模式列表从规则里收集 | 最灵活，但"全局"做什么全靠配置作者写规则；同一个按钮在不同配置里含义不同。切换时清 DNS 缓存（因为 DNS 规则可能看模式） |
| concord、honk、meow-rs | 和 mihomo 类似，在分派处按模式选一个指定的出站；强制模式在日志里写 `using GLOBAL/DIRECT` 或者自己的规则名 | — |

我们选**在分派处换出站，目标引用配置里已有的节点或分组**：不引入特殊名字和合成分组，全局入口通常就是用户自己的 selector，在线切节点、测速、保存选择都不用改；模式的含义固定，不依赖配置作者写规则。

和 mihomo 不同的一点：我们的 DNS 劫持本身就是规则（`hijack-dns`、TUN 的 `system-dns`、`direct` 入站靠规则接住），不能整张表跳过。

## 2. 路由怎么走

规则照旧从上往下匹配，**第一条终点规则决定结果**。模式只影响结果是"交给出站"或"拒绝"的情况：

- `rule`：用规则写的出站，都没命中用 `final`。
- `global` / `direct`：命中的终点规则如果是交给出站或者拒绝（`action: reject`），换成模式的出站；都没命中也是模式的出站。`hijack-dns` 照常劫持；`override` 照常改写目标（`override + outbound` 的规则先改写，再交给模式的出站）。reject 为什么也换掉见 [reject.md](reject.md) 第 3 节：切模式是绕开规则的排障手段，代价是规则里的拦截也一起失效。

**强制模式只扫前缀。** 构建时记下最后一条不是"纯交给出站或拒绝"的规则（带 `override`、`hijack-dns`，或者只改写不结束，包括内置的 `system-dns`）的位置。强制模式下只匹配到它为止：后面的规则不管哪条命中，结果都是同一个出站，不用看。这样全局、直连模式不会为了后面的 `ip-cidr` 分流规则在本地解析域名（不发 `purpose=route` 的查询）。范本把 DNS 劫持写在最前面，强制模式下只看这两条。
代价：没有路由解析的结果可以复用，直连节点设了 `reuse: always` 时，规则模式复用路由查到的地址，强制模式由拨号自己查，两次可能连到不同的 IP。省掉本地查询本来就是目的，这是预期的。

保持"第一条终点规则获胜"而不是"先跑一遍所有非转发规则"：`port: 53 → outbound: proxy` 写在 `port: 53 → hijack-dns` 前面时，前一条在三个模式下都结束匹配，换模式不会让被遮住的劫持突然生效。

**一条连接只看一次模式。** `Tunnel::route` 里取一次，路由、选节点、记连接表都用这一次的结果。之后切换模式不影响已经路由过的 TCP 连接和 UDP flow；同一个 UDP 来源发往新目标时建新 flow，用新模式（和切换 selector 一样，docs/design/groups.md 3.1）。**切换不关连接**（sing-box、mihomo 也不关）；要马上生效，用已有的"关闭所有连接"。

**连接表、日志的规则名。** 强制模式下交给模式出站的连接，规则名是 `mode=global` / `mode=direct`，`chain` 照旧是实际经过的分组和节点（`mode=global`，`select → hk`）。命中劫持的照旧是那条规则的名字。TUN 发往系统 DNS 地址的 UDP 包不经过路由（直接交给 DNS，不进连接表），和模式无关。

## 3. DNS

模式不改变 DNS 的选服：

| 查询 | 三个模式都一样 |
|---|---|
| 客户端查询（`purpose=client`） | 按 `dns.rules` / `dns.final`；fake-ip 照旧发假地址。切到全局前拿到的假 IP 仍能反查回域名，代理收到的是域名 |
| 路由（`purpose=route`） | 只有规则模式、和强制模式下前缀里的 `ip-cidr` 规则才会触发 |
| 直连拨号（`purpose=dial`） | 用实际拨号的 direct 节点的 tag 和它的 `resolve` 设置 |
| 节点解析（`purpose=node`） | 不变 |

所以"全局"不会把本来直发的 DNS 上游改成经代理，"直连"也不会把写了代理 detour 的 DNS 上游改成直发。需要某个 DNS 上游经代理访问，就给它写 `detour`，三个模式下都生效。（fake-ip 下代理收到的是域名、由远端解析，但客户端的查询仍在本地回答，节点自己的解析也照旧。）因为选服不看模式，**切换不清 DNS 缓存、不动 fake-ip 映射**（sing-box 清缓存是因为它的 DNS 规则能看模式）。

## 4. 配置

```yaml
route:
  default-mode: rule   # rule | global | direct，默认 rule
  global: select       # 全局模式交给谁：节点或分组，默认 = final
  direct: direct       # 直连模式交给谁：必须是 type: direct 的节点
  final: select
```

- `default-mode`：叫 default 是因为宿主保存的选择优先（第 5 节），和 selector 的 `default` 一个意思。
- `global`：默认等于 `final`。`final` 本身是直连时全局也是直连，App 显示实际的目标，用户能看出来。
- `direct`：默认是第一个 `type: direct` 的节点。一个也没有时内核自己建一个（默认的 `resolve`），保证三个模式总是都能用。它的 tag 是 `/direct`：配置里的 tag 不能带 `/`，不会和用户的出站重名（比如一个叫 `direct` 的 socks 节点）。它只给直连模式用，不在出站表里：分组、路由规则、`dns.rules` 的 `outbound` 不能引用它，要引用就自己声明一个 direct 节点。

## 5. 状态和保存

- **内核**：模式放在 `Router` 里（一个原子量），`Control::mode()` 读、`Control::set_mode()` 写，只写内存。启动时由宿主传入保存的模式，没有就用 `default-mode`；在入站开始接流量之前就确定。热更新时怎么带过去（沿用本轮的，还是用户没选过时跟新配置的 `default-mode`）到做热更新时再定（architecture.md 5.4）。
- **宿主保存**（内核不写文件）：iOS 存在 App Group 的 `mode.json`（一个 JSON 字符串，如 `"global"`），和 `selections.json` 同一把锁（docs/design/groups.md 第 7 节）：只存用户显式选过的；启动、预览时读坏了、读不出来都当作没有并警告。只有一个值，保存时直接覆盖，不用先读（分组选择要读出旧数组再合并，所以读不出来时不能写）。两个写入者：隧道运行时 NE 在切换成功后写，没运行时 App 预选写。模式不跟配置绑定：换配置后仍是同一个模式，实际目标由新配置决定。
- **桌面 CLI**：没有保存，用 `default-mode`。

## 6. 接口

| 层 | 内容 |
|---|---|
| `Control` | `mode() -> ModeInfo { mode, global, direct }`（后两个是正在运行的内核里目标出站的 tag），`set_mode(Mode)` |
| 离线预览 | `Config::preview_mode(saved) -> ModeInfo`，和启动用同一份解析代码（`route.global` / `direct` 的默认值、校验） |
| FFI | `spectra_start` 加一个 `mode` 参数（NULL = 用配置的；保存的值认不出来时警告后用配置的）；`spectra_mode`；`spectra_set_mode`（值不对报错）；`spectra_config_mode(config, mode)` 离线预览 |
| IPC | 版本 3。`GroupsSnapshot` 带上 `mode`（同一次运行、同一个 revision 里一起取）；新命令 `setMode(mode)`，有副作用要带 run，回复沿用 `.selected(snapshot, saveError)` |
| App | 首页「出站模式」三张卡片（规则 / 全局 / 直连），全局、直连在下面写实际目标。不依赖分组：没有分组、只有节点的配置也能切换。在线经 NE 切换，离线写 `mode.json`，和分组的预选走同一个提交队列、同样的校验（点击时的配置摘要）和失败处理；模式保存失败的记录不分配置：启动时不管现在是哪份配置都拦一次；之后任何一次保存成功都清掉它（在线保存成功只清点击之前那段离线里记下的，回复晚到、界面已经回到离线时也清）。在线切换先等点击之前受理的离线预选写完，迟到的离线写入不会盖掉在线保存的。在线切换生效但没能保存时，显示本轮已切换、下次启动会回到旧的模式 |
| NE 启动 | 配置、分组选择、模式在同一次持锁里读出来（`StartInputs`），第一条连接就是保存的模式 |

## 7. 推迟的

- **`direct` 入站连回自己。** `direct` 入站的目标就是它自己的监听地址，规则交给代理时由远端去连；切到直连（或者全局选中了直连节点）后，内核会拨回自己的监听端口。规则模式下没被规则接住时本来就会这样（范本里有注释），模式让它更容易碰到；连接数有上限兜底。以后在选到节点之后加一个窄的检查：来自 `direct` 入站、叶节点是直连、目标仍是这个入站的监听地址时报错，TCP 和 UDP 新 flow 都覆盖。现在的办法是端口转发都用 `override` 改写到实际的服务地址。
