# provider、id 与分组成员设计

配置文件：[config.yaml](config.yaml) 第四、五节　DNS 说明：[README.md](README.md)

---

## 1. 一句话总结

- **provider 不是一种独立的东西，而是"配置片段的来源"**。它取回的片段与主配置格式相同，内容会合并进 `outbounds` / `inbounds`。
- 合并后的每个条目都带有 `provider` 标记，手写的条目则为空。
- **tag 给人看，id 用来定位**。id 由 `(provider, tag)` 确定性地生成，订阅刷新后保持不变。id 只在运行时使用，不是配置语法。
- **分组只有一个 `members` 字段**。每一项要么是点名（字符串），要么是查询（映射）。

---

## 2. 为什么这样设计

mihomo 的做法：provider 是一个独立概念，里面装着一批节点，分组用 `use:` 引用它。这样，出站就有了两种来源，引用方式也不一样，口径不统一。

新设计：运行时只有**一份**出站列表、**一份**入站列表，provider 只是条目上的一个属性。

```
                    ┌──────────────┐
  主配置 ──────────▶│              │
                    │  outbounds   │──▶ 路由 / 分组 / 面板
  provider sub1 ──▶│ （合并后的   │
  provider sub2 ──▶│   一份列表） │
                    └──────────────┘
```

分组以前写的 `use: [sub1]`，现在只是一个查询条件 `{ from: sub1 }`，不再需要单独的概念。

---

## 3. provider 的配置

```yaml
providers:
  - tag: sub1
    url: https://example.com/sub
    interval: 1h
    format: auto
    allow: [outbounds]
    drop: { name: "剩余|过期|官网" }
```

| 字段 | 说明 |
|---|---|
| `tag` | provider 的名字。不能包含 `/`，也不能叫 `config`（保留名，见第 6 节） |
| `url` / `path` | 远程地址或本地文件 |
| `interval` | 刷新间隔 |
| `format` | 片段的格式（自家格式 / clash yaml / base64 链接…），内核统一转换成自家格式 |
| `allow` | 允许提供哪些部分，默认 `[outbounds]` |
| `drop` | 加载时直接丢弃的条目，结构与第 6 节的查询相同（不含 `from`） |

provider 取回的片段（经过 `format` 转换后）就是主配置的一个子集：

```yaml
outbounds:
  - tag: 香港01
    type: vless
    server: hk1.example.com
    ...
  - tag: 日本02
    type: trojan
    ...
```

### 为什么要有 `drop`

订阅里经常混着"剩余流量""过期时间"这类信息节点。它们在所有分组里都不想要，应该在 provider 上一次性去掉，而不是在每个分组里重复排除。被 `drop` 掉的条目不会出现在运行时列表中，面板上也看不到。

`drop` 是用户的主动选择，和第 8 节的"内核不修复上游错误"不矛盾：内核不会**自动**修改数据，但用户可以明确说"这些我不要"。

---

## 4. 运行时的样子

```
tag        type      provider   id
direct     direct    -          direct
proxy      selector  -          proxy
auto       url-test  -          auto
香港01     vless     sub1       sub1/香港01
日本02     trojan    sub1       sub1/日本02
香港01     vless     sub2       sub2/香港01     ← tag 相同，但 id 不同
```

- **tag**：保持原样，面板上直接显示"香港01"。
- **provider**：这个条目的来源，手写的为空。
- **id**：唯一标识，面板、API、日志，以及 selector 保存选中项时都使用它。

---

## 5. id 规则

### 5.1 生成方式

```
provider 为空    → id = tag
provider 不为空  → id = provider/tag
```

### 5.2 约束

1. **手写条目的 tag 和 provider 的名字中不能包含 `/`。** 违反时加载配置报错。否则手写一个名叫 `sub1/香港01` 的条目，就会和 provider `sub1` 里的 `香港01` 撞 id。
2. **provider 内部条目的 tag 可以包含任意字符，包括 `/`。** 解析 id 时按**第一个** `/` 切分，所以不会产生歧义。
3. **同一个 provider 内 tag 必须唯一**（见第 8 节）。
4. **入站和出站各自独立编号。** 出站的 `sub1/xxx` 和入站的 `sub1/xxx` 互不相关，API 用路径区分：`/outbounds/{id}`、`/inbounds/{id}`。

满足这些约束后，id 在同一类条目中一定唯一。

### 5.3 为什么用 (provider, tag)，而不用内容哈希

关键在于**稳定**。selector 记住的选中项、面板上的延迟和流量统计，都依赖 id 在刷新前后保持不变。

| 情况 | 用 (provider, tag) | 用内容哈希 |
|---|---|---|
| 节点换了服务器地址或密码 | id 不变 ✅ | id 改变，选中项丢失 ❌ |
| 节点改了名字 | id 改变，视为新节点 | id 不变 |

改名本来就意味着"另一个节点"，所以视为新节点是合理的。

---

## 6. 分组成员：`members`

### 6.1 写法

分组只有一个 `members` 字段。列表里的每一项，要么是**点名**，要么是**查询**：

```yaml
- tag: auto
  type: url-test
  members:
    - my-vps                                              # 点名
    - { from: [sub1, sub2], name: "香港|HK" }             # 查询
    - { from: sub3, name: "日本", not: { name: "IPLC" } } # 查询 + 排除
    - { from: config, type: [vless, trojan] }             # 查询手写的节点
```

### 6.2 规则

**字符串 = 点名**

- 只能点名**手写**的条目，可以是普通出站，也可以是分组。
- 配置里**不能点名 provider 里的某一个节点**：订阅内容随时会变，把远端节点的名字写死在配置里很脆弱。
- 点名的条目不存在时，加载配置报错。

**映射 = 查询**，在所有**非分组**的出站中挑选

| 字段 | 含义 | 不写时 |
|---|---|---|
| `from` | 来源，可以写一个或多个；`config` 表示手写的条目 | 所有来源 |
| `name` | 名字正则 | 不限 |
| `type` | 协议类型，可以写多个 | 不限 |
| `not` | 结构与查询相同（不含 `from`），从**本项**的结果中排除 | 不排除 |

- 同一项内的各字段是**"且"**，字段内的列表是**"或"**。
- 分组不参与查询，避免"香港自动"按名字筛到自己或别的分组而造成循环。需要把分组作为成员时，就点名它。
- `{}` 表示所有非分组出站。

**展开**

- 列表**从上往下**展开，按 id **去重，先出现的保留**。
- 成员的顺序就是书写的顺序；同一项查询的结果，按候选池的固定顺序排列：手写条目按配置中的顺序，provider 按 `providers` 中声明的顺序，同一 provider 内按文件中的顺序。
- 相关 provider 刷新后，重新展开一次。
- 展开结果为空时不报错，分组暂时为空并给出警告（比如订阅暂时拉取失败、正则写错）。空分组被使用时怎么处理，放到分组字段设计时再定。

### 6.3 常见写法

```yaml
# 所有节点（包括手写的）
members: [{}]

# 两个订阅里的香港节点
members:
  - { from: [sub1, sub2], name: "香港" }

# 只要手写的节点
members:
  - { from: config }

# 自建节点放最前面，后面接订阅里的所有节点
members:
  - my-vps
  - { from: [sub1, sub2] }

# 汇总几个地区分组
members: [香港自动, 日本自动, direct]
```

### 6.4 与 mihomo 对比

mihomo 一直在堆字段：`proxies`、`use`、`filter`、`exclude-filter`、`exclude-type`、`include-all`、`include-all-proxies`、`include-all-providers`，一共 8 个。

| 需求 | mihomo | 新设计 |
|---|---|---|
| 点名 | `proxies: [...]` | `- my-vps` |
| 引入订阅 | `use: [sub1]` | `- { from: sub1 }` |
| 订阅 + 筛选 | `use` + `filter` | `- { from: sub1, name: ... }` |
| 包含手写节点 | `include-all-proxies` | `- { from: config }` |
| 全部 | `include-all` | `- {}` |
| 排除 | `exclude-filter` / `exclude-type`（只对 provider 节点生效） | `not:`，对所有来源统一生效 |
| 不同订阅用不同条件 | 做不到，只能拆成多个分组 | 多写几项 |
| 去掉订阅里的信息节点 | provider 上的 `exclude-filter` | provider 上的 `drop` |

源码位置：`adapter/outboundgroup/parser.go` 第 84–115 行。

### 6.5 暂不加入：正则简写

可以规定 `/.../` 形式的字符串表示 `{ name: "..." }`：

```yaml
members:
  - my-vps
  - /香港|HK/
```

但这样字符串就有了两种含义（点名和正则）。先不加，等确实觉得啰嗦了再说。

---

## 7. 名字冲突：与 mihomo 的对比

| 情况 | mihomo | 新设计 |
|---|---|---|
| 手写节点、分组之间重名 | 报错 | 报错 |
| 配置中点名 provider 里的节点 | 不能（分组的 `proxies:` 查不到） | 不能 |
| 同一个 provider 内重名 | 悄悄只保留第一个 | 拒绝这次更新并报错（第 8 节） |
| 不同 provider 之间、provider 与手写之间重名 | 不检查；selector 按名字找，**后一个永远选不到** | 允许；id 不同，可以分别选中 |
| 绕过重名的办法 | `override.additional-prefix` 给节点改名 | 不需要 |

源码位置：`config/config.go`（手写重名检查）、`adapter/outboundgroup/parser.go`（`getProxies`）、`adapter/provider/provider.go`（provider 内去重）、`adapter/outboundgroup/selector.go`（`Set` 按名字匹配）。

---

## 8. 校验：内核不修复上游的错误

provider 取回的数据不合法时，内核**不尝试修复**，而是**拒绝这次更新**：

- 这次取回的数据整体作废。
- 继续使用上一次成功加载的版本；如果是第一次加载，这个 provider 就为空。
- 在日志和面板上报错，指出是哪个 provider 的哪个条目出了什么问题。

视为不合法的情况包括（在 `drop` 之后检查）：

- 同一个 provider 内有重名的 tag
- 缺少必填字段
- 协议或字段不受支持
- 包含 `allow` 中未允许的部分

像"自动给重名节点改名"这类修补，应该放在内核之外（订阅转换服务、面板等）完成。

---

## 9. 安全边界

1. **`allow` 默认只包含 `outbounds`。** 入站意味着在本机开端口、接受连接，不能因为远端一份文件就自动开端口。需要时必须显式写上 `allow: [outbounds, inbounds]`。
2. **provider 只能提供 `outbounds` 和 `inbounds`。** `route`、`dns` 等全局配置不能由 provider 提供，否则远端就能改写你的分流逻辑。
3. **provider 的条目是只读的。** API 和面板不能修改它们，因为下次刷新就会被覆盖。如果需要统一调整（比如给某个 provider 的所有节点开启 `tcp-fast-open`），以后可以设计专门的本地覆盖规则。

---

## 10. 刷新时的行为

刷新是**原子替换**：先在旁边把新版本完整准备好，全部成功后一次切换；中途任何一步失败，都按第 8 节处理，继续用旧版本。不能"先删旧的、再加新的"，否则新条目准备失败（比如入站端口被占用）时，旧版本已经没了。

1. 取回数据，转换格式，执行 `drop`，校验（不通过就按第 8 节处理）。
2. 准备一份新快照：用新条目替换 `sub1` 的旧条目，重新展开涉及 `sub1` 的分组（包括 `from` 不写的），重新检查依赖（有没有成环等），准备好需要的资源（比如入站要先监听上端口）。这一步只在旁边做，不影响正在用的版本。
3. 全部成功后，一次性切换到新快照。
4. selector 当前选中的 id 如果还在**新的成员列表**里，就保持不变；否则回退到第一个成员。
5. 已经建立的连接不中断，继续使用旧的条目，直到连接结束；只有新连接使用新版本。

注意：同一个 id 在更新后可能换了地址或密码。id 只表示"逻辑上是同一个节点"，运行时的对象是新建的，新旧两份可以同时存在（旧连接用旧的）。

另外，下载大小、条目数量、同时刷新的 provider 数量都要有上限，防止一份异常的订阅把内存撑爆。

---

## 11. 待定问题

1. **入站 provider 的粒度。** 服务端真正需要的往往是"用户列表"（例如由面板下发），而不是整个入站。到时候可能要增加更细的粒度，比如只允许 provider 提供某个入站的 `users`。
2. **本地覆盖规则的语法。** 也就是第 9 节第 3 条提到的统一调整。
3. **查询字段是否需要扩展。** 目前只有 `from`、`name`、`type`、`not`。以后可能需要按地区、自定义标签等筛选。
4. **保留名 `config` 是否合适。** mihomo 用的是 `default`。
