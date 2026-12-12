# 域名匹配条件

配置文件：[config.yaml](../../config.yaml)　代码：`src/domain.rs`（路由规则和 DNS 分流表共用）

---

## 1. 写法

路由规则（`route.rules[].match`）和 DNS 分流表（`dns.rules[].match`）都有四个域名字段：

| 字段 | 例子 | 命中 | 不命中 |
|---|---|---|---|
| `domain` | `example.com` | `example.com` | `a.example.com` |
| | `+.example.com` | `example.com`、`a.b.example.com` | `badexample.com` |
| `domain-keyword` | `cdn` | `mycdn.net`、`a.cdn` | `cd.n` |
| `domain-wildcard` | `*.example.com` | `a.example.com`、`a.b.example.com` | `example.com` |
| | `img?.example.com` | `img7.example.com` | `img10.example.com` |
| `domain-regex` | `^img\d+\.b\.net$` | `img12.b.net` | `img12.b.net.cn` |

```yaml
route:
  rules:
    - match: { domain: "+.example.com", domain-keyword: [cdn, media] }
      action: { type: route, outbound: direct }
    - match: { port: 443, domain-wildcard: "*.googlevideo.com" }
      action: { type: route, outbound: proxy }
```

**四个字段合起来是一个条件，之间是"或"**：任何一项命中就算，再和规则的其他条件（`inbound`、`port`、`ip-cidr`、DNS 的 `purpose`……）"且"。上面第一条命中 `a.example.com` 和 `mycdn.net`。四个字段都没写时不参与判断（写成空列表 `[]` 是配置错误，不当成没写）；写了任何一项的话，目标是 IP 又没有反查到的域名时不命中，连 `domain-wildcard: '*'` 也不命中。

为什么不是"且"：同一条规则里同时写 `domain` 和 `domain-keyword`，用意几乎都是"这些域名之一"，"且"的组合（既是 `example.com` 的子域名、又含 `cdn`）用正则或通配符一项就能写出来。

**只有域名这几项组内是"或"。** `ip-cidr` 不进这个组，和域名照旧是"且"，否则已有配置的结果会变。

规则集（`rule-set`，[rule-set.md](rule-set.md)）不加进这个组：它是一个独立的条件，和域名组"且"。

## 2. 语义

匹配的对象是规范化过的域名：ASCII 字母转小写、去掉末尾的（所有）点。

**国际化域名用 `xn--` 开头的 Punycode 写。** 内核不做 IDNA 转换：TUN、DNS 查询里的名字本来就是 Punycode；socks 客户端可能直接发 UTF-8 主机名，而 DNS 报文里的非 ASCII 字节会显示成 `\DDD`，同一个名字从不同入口进来的样子可能不同。非 ASCII 字符只做 ASCII 大小写折叠以外的原样比较。

| 字段 | 语义 |
|---|---|
| `domain` | 精确，或 `+.` 开头时是它本身和所有子域名（按标签边界）。配置里的值也转小写、去末尾的点。单独一个 `.` 是 DNS 的根（根查询的名字是空的），分流表里可以用 |
| `domain-keyword` | 字面子串，可以跨标签。配置里的值转小写；点照样算，**不去掉末尾的点**（`cdn.` 不命中 `cdn2.example`），`*` `?` 也是字面字符 |
| `domain-wildcard` | 要匹配**整个**域名。`*` 是任意多个（包括零个）字符，`?` 是一个字符，**都可以是点**；所以 `*.a.com` 不命中 `a.com`（模式里还有一个点）。只要一层子域名时写正则 `^[^.]+\.a\.com$`。配置里的值转小写、去末尾的点，连续的 `*` 合并。按字节比较：`?` 吞掉一个**字节**，所以 `??.example` 能命中 `é.example`（两个字节） |
| `domain-regex` | 不分大小写，**不自动锚定**：`api\d` 命中 `xapi3.example`，要匹配整个域名自己写 `^…$`。不把模式整个转小写（会把 `\D` 改成 `\d`），而是用不分大小写的编译选项。关了 Unicode（第 4 节）：`\w` `\d` 只认 ASCII；`.` 吞任意一个（不是换行的）**字节**，所以 `^.$` 不命中 `é`（两个字节），`^..$` 命中；模式里写 `(?u:…)` 可以局部打开 |

## 3. 加载时检查

写错的配置加载时就报错，不留下永远不命中的规则。写法不对（语义错误）时，错误说明是第几条规则、哪个字段的第几项；太长的原文只显示开头 64 个字符和总长度。类型不对（比如列表里写了一个映射）在更早的 YAML 解析阶段就报错，只能说到 `match` 这一层：

```
第 2 条路由规则: match.domain-wildcard 第 3 项 "[ab].com": 不能有 '['：只能是字母、数字和 - _ . * ?
```

| 字段 | 检查 |
|---|---|
| 全部 | 每一项不能是空字符串；配置里写成空列表 `[]` 报错（不用就不写），规则集文件里 `[]` 是零项（[rule-set.md](rule-set.md) 第 3 节）；不能有空白、控制字符 |
| `domain` | 不能有 `*` `?`：提示改用 `domain-wildcard`，真要匹配字面的 `*`（DNS 查询名可以有）用 `domain-regex: '^\*\.a\.com$'`。`+.`、只有点（单独的 `.` 除外）、空标签（去掉末尾的点后，开头的点或连续的点，包括 `+..a.com`）报错。ASCII 字符只能是字母、数字和 `- _ .`（非 ASCII 的不拦：socks 客户端可以直接发 UTF-8 主机名），`example.com:443`、`https://a.com`、`a.com/` 这类抄进来的 URL、`host:port` 报错，提示端口写在 `port`、IP 和网段写在 `ip-cidr`；整个是 IP 地址的（`1.2.3.4`）也报错：目标是 IP 的连接按 IP 路由，写成域名的 IP 也换成了 IP，不会拿它当域名比。这两类写法本身没错，只是永远不会命中：规则集文件里的不报错，跳过、计数（[rule-set.md](rule-set.md) 3.3），配置里写的（包括规则集的 `inline`）报错。这些都只约束配置和名单：socks 客户端发来的目标照样可以是任意字符串，只是 `domain` 写不出这样的值（要匹配就用 `domain-regex`） |
| `domain-wildcard` | 只能是字母、数字和 `- _ . * ?`；不能以 `+.` 开头（提示这是 `domain` 的写法）；不能有空标签（去掉末尾的点后，开头的点或连续的点；所以 `*.a.com..` 是可以的，和 `domain` 一样） |
| `domain-regex` | 原文最长 2 KiB，嵌套最深 64 层，编译出的 NFA 最大 64 KiB（挡住 `(a{100}){100}` 这类原文短、展开大的；这是编译规模的上限，不是这个正则总共占多少内存）；不支持的语法（环视、反向引用、`\p{…}`） |

不限制正则的总个数：内存按个数线性增长（第 4 节），以后 geosite 里本身就有正则条目，到时按真机测量定预算。

## 4. 性能

一条连接按顺序试规则，每条规则先判不用解析的条件，域名组里便宜的先判：`domain` → `domain-keyword` → `domain-wildcard` → `domain-regex`，有一项命中就不再往下。域名组没过时，同一条规则的 `ip-cidr` 不会去解析。

各种匹配的开销（Apple M 系列，release，12 个常见域名的平均，2026-12）：

| 写法 | 一次 |
|---|---|
| `domain`（后缀） | < 1 ns |
| `domain-keyword` | 5–14 ns |
| `domain-wildcard` | 1–15 ns |
| `domain-regex` | 6–21 ns（一条规则的正则合成一组一次判完，200 个一组约 100–250 ns） |

**一条规则写很多项时。** 四个字段编译成和规则集同一套索引（`DomainSet`，[rule-set.md](rule-set.md) 第 5 节）：`domain` 的精确、后缀放进排好序的字节池；关键字去掉被别的关键字覆盖的，到 32 个编成 Aho–Corasick 自动机；正则合成一组；规范化后相同的通配、名字去掉。后缀到 32 个时按标签二分查找（查整个名字，再从每个点后面取切片查），少的逐项比较：每一级都是一次二分，项少时反而慢。手写 `domain` 列表实测（release，Apple M 系列，6 个域名的平均）：

| 后缀个数 | 一次（索引） | 一次（逐项比较） |
|---|---|---|
| 1 | 约 8 ns（逐项） | 约 4 ns |
| 32 | 约 65–110 ns | 约 65–100 ns |
| 5000 | 约 200–280 ns | 约 7 µs |

（`cargo test --release --lib domain::tests::domain_list_speed -- --ignored --nocapture`）报错照样按字段、原来的顺序逐项检查，先报写错的那一项，再去重、建索引。

通配符没有用正则实现：按字节比较，遇到不匹配时退回到最近一个 `*` 多吞一个字节，不递归，最坏时间是模式长度 × 域名长度，额外空间是常数，避免正则和回溯的最坏情况。

**正则引擎：完整版 `regex`，只开 `perf-dfa`、`perf-literal`，关 Unicode，用 bytes 接口。** 同一条规则的 `domain-regex` 合成一个 `RegexSet`。和 regex-lite 比：

| | regex（选用） | regex-lite |
|---|---|---|
| 一次匹配 | 6–21 ns | 33–435 ns |
| 合成一组 | 有 `RegexSet`，200 个判一次约 100–250 ns | 没有，只能一个个试（200 个约 70 µs） |
| 每个正则的内存（编译 200 个后的峰值 RSS 增量平均） | 约 24 KB（限制惰性 DFA 缓存也降不下来，主要是编译出的结构） | 约 6 KB |
| 二进制增量（`scepter` release） | 约 650 KB | 约 140 KB |

两者都保证线性时间。选完整版是为了不留以后再换的坑：以后 `domain-set`（geosite 里本身有正则条目）会带来成百上千个正则，那时 lite 一个个试太慢，完整版直接用同一套 `RegexSet`。代价是内存和体积：手写规则几十个正则时多几百 KB，iOS 的 Network Extension 负担得起；正则多到上千个时（约 24 MB）要按真机测量定预算。

- 只开两个性能特性：惰性 DFA 是主要的加速，字面量预筛让 `telemetry|tracking` 这类先按字面找。onepass、回溯引擎只对捕获组有用，这里只问"命不命中"，不要。
- 关 Unicode：域名是 ASCII（国际化域名是 Punycode），省掉 Unicode 数据表。所以 `\w` `\d` 只认 ASCII、`\p{…}` 报错；非 ASCII 的字面字符按 UTF-8 字节照样能匹配（socks 的目标可以是 UTF-8 主机名）。关了 Unicode 的模式可能匹配到非法 UTF-8（比如 `.` 匹配单个字节），`str` 接口不允许，所以用 bytes 接口。
- 加载时先一个个检查（报错能说出是第几项），再合成一组。检查和合组用同一套编译设置（单个检查也是一个只有一项的 `RegexSet`），只有一项时检查的结果就是最终的；编译上限按个数放大，单个超限的在逐个检查时就被挡住。
- **匹配时的内存。** 搜索用的缓存在第一次用到时建，放在池里给并发的搜索借用，每份按需增长（测到 16 个正则第一次匹配有六十多次分配，之后同一线程为 0）。其中惰性 DFA 转移表的大约容量（`dfa_size_limit`）按一组的个数放大：每个 8 KiB，最少 64 KiB，最多 2 MiB（regex 的默认值）；退回 NFA 模拟时另有工作区。**不能太小**：放不下时惰性 DFA 直接不用，退回 NFA 模拟，200 个一组时上限 64 KiB 就从约 200 ns 掉到约 80 µs，256 KiB 正常。
- **iOS 的总预算还没有。** NFA 编译规模、DFA 转移表都只按一组限制，两张表之间、整个配置没有共享的上限。手写规则的量级不需要；等 `domain-set` 带来大批正则时，给受限环境（`limits` 的 constrained 档）加整个配置的正则预算，在真机上测预检、启动、第一次并发匹配三个时刻的峰值后定数。

## 5. 以后

- 大批量的域名名单已经由规则集做了（[rule-set.md](rule-set.md) 第 5 节：精确、后缀用排序的字节池二分，大量关键字用 Aho–Corasick），手写规则也用同一套索引（第 4 节）。路由规则之间仍然按顺序，因为 `override` 会换掉目标，不能事先把整张表的结果算好。
- 匹配全部是同步的，路由时不会因为域名条件等待。
