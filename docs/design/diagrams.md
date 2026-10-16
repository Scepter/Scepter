# 流程图：mihomo 与新设计的对比

配套文档：[README.md](README.md)　配置：[config.yaml](config.yaml)

在新设计里，fake-ip 和 real-ip 不是入站的模式，而是分流表的结果：客户端查询命中指向 `fake` server 的规则就是 fake-ip，否则就是 real-ip（见 README 4.1、4.4）。

以下所有图都以"应用访问 `a.com`"为例。图里省略了"解析代理节点自身域名"这一步，因为两种设计在这一步上没有区别。

mihomo 的行为对照的是源码：`tunnel/tunnel.go`（`preHandleMetadata`、`resolveMetadata`）和 `adapter/outbound/direct.go`。

---

## 图 1：mihomo · fake-ip

```mermaid
sequenceDiagram
    autonumber
    participant App as 应用
    participant In as DNS 入站
    participant R as 路由
    participant NS as nameserver<br/>(+policy)
    participant DNS2 as direct-nameserver
    participant D as direct 出站
    participant P as 代理出站

    App->>In: a.com 的 IP 是多少?
    In-->>App: 198.18.0.5（假 IP，没有真正解析）
    App->>R: 连接 198.18.0.5
    Note over R: 反查得到 a.com<br/>清空假 IP，此时连接上只有域名

    R->>R: 按顺序匹配域名规则
    opt 走到第一条 IP 规则（没有 no-resolve）
        R->>NS: 解析 a.com
        NS-->>R: 1.1.1.1
        Note over R: 用 1.1.1.1 匹配 GEOIP / IP-CIDR
    end

    alt 结果是 direct
        R->>D: 目标 a.com（附带 1.1.1.1）
        Note over D: TCP 拨号只传域名<br/>1.1.1.1 被丢弃
        D->>DNS2: 再次解析 a.com
        DNS2-->>D: 2.2.2.2
        Note over D: ⚠ 判断用的是 1.1.1.1<br/>实际连接的是 2.2.2.2
    else 结果是代理
        R->>P: 目标 a.com
        Note over P: 把域名原样发给远端<br/>（第 5 步的解析白做了）
    end
```

**要点**

- 在遇到 IP 规则之前就命中的连接，不会在本地解析。这一点和新设计一样。
- 一旦走到 IP 规则并且结果是 direct，就会再解析一次。如果配置了 `direct-nameserver`，这次会问另一台服务器，IP 可能不一致。没配置时问的是同一台服务器，会命中缓存，IP 也一致。

---

## 图 2：mihomo · real-ip（redir-host）

```mermaid
sequenceDiagram
    autonumber
    participant App as 应用
    participant In as DNS 入站
    participant R as 路由
    participant NS as nameserver<br/>(+policy)
    participant DNS2 as direct-nameserver
    participant D as direct 出站
    participant P as 代理出站

    App->>In: a.com 的 IP 是多少?
    In->>NS: 解析 a.com
    NS-->>In: 1.1.1.1
    In-->>App: 1.1.1.1（同时记下 1.1.1.1 ↔ a.com）
    App->>R: 连接 1.1.1.1
    Note over R: 反查得到 a.com<br/>连接上同时有域名和 1.1.1.1

    R->>R: 按顺序匹配，IP 规则直接用 1.1.1.1

    alt 结果是 direct
        R->>D: 目标 a.com（附带 1.1.1.1）
        Note over D: TCP 拨号只传域名<br/>1.1.1.1 被丢弃
        D->>DNS2: 再次解析 a.com
        DNS2-->>D: 2.2.2.2
        Note over D: ⚠ 应用以为连的是 1.1.1.1<br/>实际连接的是 2.2.2.2
    else 结果是代理
        R->>P: 目标 a.com
        Note over P: 把域名原样发给远端
    end
```

**要点**

- 每个域名都会先由 nameserver 解析一次（这是 real-ip 本身决定的）。
- 走 direct 时还会再解析一次，问题和图 1 相同。
- 来源记录：mihomo 不知道 1.1.1.1 是由哪台服务器解析出来的，所以 direct 出站也无法判断能不能复用。

---

## 图 3：新设计 · fake-ip

```mermaid
sequenceDiagram
    autonumber
    participant App as 应用
    participant In as DNS 入站
    participant R as 路由
    participant T as DNS 分流表<br/>（唯一一份）
    participant D as direct 出站
    participant P as 代理出站

    App->>In: a.com 的 IP 是多少?
    In-->>App: 198.18.0.5（假 IP，没有真正解析）
    App->>R: 连接 198.18.0.5
    Note over R: 反查得到 a.com<br/>此时连接上只有域名

    R->>R: 按顺序匹配域名规则
    opt 走到第一条需要 IP 的规则（没有 no-resolve）
        R->>T: 解析 a.com（purpose=route）
        T-->>R: 1.1.1.1，resolved_by=X
        Note over R: 后面的 IP 规则都用 1.1.1.1
    end

    alt 结果是 direct
        R->>D: 目标 a.com（可能附带 1.1.1.1 和 X）
        D->>D: 查分流表：直连拨号该问谁? 得到 Y
        alt 连接上没有 IP
            D->>T: 解析 a.com（问 Y）
            T-->>D: IP
            Note over D: 只解析了这 1 次
        else Y == X，或 reuse: always
            Note over D: ✅ 直接复用 1.1.1.1<br/>判断用的 IP = 实际连接的 IP
        else Y != X
            D->>T: 解析 a.com（问 Y）
            T-->>D: 2.2.2.2
            Note over D: 重新解析是配置明确要求的<br/>（分流表中给直连单独指定了服务器）
        end
    else 结果是代理
        R->>P: 目标 a.com
        Note over P: 把域名原样发给远端
    end
```

---

## 图 4：新设计 · real-ip

> 注意：图里"反查得到 a.com 和 X"是理想情况。同一个 IP 可能被多个域名、多个客户端、不同服务器的查询得到，连接本身无法证明它对应哪一次查询，所以反查出的域名和来源只能当作提示，路由以目标 IP 为准。见 [tun.md](tun.md) 4.2 第 4 条。

```mermaid
sequenceDiagram
    autonumber
    participant App as 应用
    participant In as DNS 入站
    participant R as 路由
    participant T as DNS 分流表<br/>（唯一一份）
    participant D as direct 出站
    participant P as 代理出站

    App->>In: a.com 的 IP 是多少?
    In->>T: 解析 a.com（purpose=client）
    T-->>In: 1.1.1.1，resolved_by=X
    In-->>App: 1.1.1.1（同时记下 1.1.1.1 ↔ a.com，以及 X）
    App->>R: 连接 1.1.1.1
    Note over R: 反查得到 a.com 和 X<br/>连接上有域名、1.1.1.1 和来源 X

    R->>R: 按顺序匹配，IP 规则直接用 1.1.1.1

    alt 结果是 direct
        R->>D: 目标 a.com（附带 1.1.1.1 和 X）
        D->>D: 查分流表：直连拨号该问谁? 得到 Y
        alt Y == X，或 reuse: always
            Note over D: ✅ 直接复用 1.1.1.1<br/>应用拿到的 IP = 实际连接的 IP
        else Y != X
            D->>T: 解析 a.com（问 Y）
            T-->>D: 2.2.2.2
            Note over D: 重新解析是配置明确要求的
        end
    else 结果是代理
        R->>P: 目标 a.com
        Note over P: 把域名原样发给远端
    end
```

---

## 图 5：direct 出站如何决定"复用还是重新解析"

```mermaid
flowchart LR
    subgraph M["mihomo（TCP）"]
        direction TB
        M1[收到连接] --> M2{有域名?}
        M2 -- 有 --> M3[用 direct-nameserver<br/>重新解析域名]
        M2 -- 没有 --> M4[直接连 IP]
    end

    subgraph N["新设计"]
        direction TB
        N1[收到连接] --> N2{有域名?}
        N2 -- 没有 --> N8[直接连 IP]
        N2 -- 有 --> N3[查分流表<br/>直连拨号该问谁 → Y]
        N3 --> N4{连接上已有 IP?}
        N4 -- 没有 --> N7[问 Y 解析]
        N4 -- 有 --> N5{reuse 设置}
        N5 -- always --> N6[复用已有 IP]
        N5 -- never --> N7
        N5 -- same-upstream --> N9{Y == resolved_by?}
        N9 -- 是 --> N6
        N9 -- 否 --> N7
    end
```

mihomo 的 UDP 路径稍微聪明一点：只有"连接上没有 IP"或"direct-nameserver 与 nameserver 不是同一个"时才重新解析。不过它比较的是两台服务器整体，而不是这个 IP 实际出自哪台服务器。

---

## 汇总：解析次数与 IP 是否一致

"次数"指本地发起的解析；"缓存"表示第二次是同一台服务器，不会产生网络请求。

| 模式 | 场景 | mihomo | 新设计（默认 `same-upstream`） |
|---|---|---|---|
| fake-ip | 域名规则命中 → direct | 1 | 1 |
| fake-ip | 域名规则命中 → 代理 | 0 | 0 |
| fake-ip | IP 规则后 → direct | 2（配了 direct-nameserver 时 IP **可能不一致**；没配时第二次走缓存） | 1；只有给直连单独指定了服务器时才是 2 |
| fake-ip | IP 规则后 → 代理 | 1（白做） | 1（白做，无法避免） |
| real-ip | → direct | 2（同上） | 1；只有给直连单独指定了服务器时才是 2 |
| real-ip | → 代理 | 1（real-ip 本身决定） | 1（同左） |

两者的差别集中在**"→ direct"这几行**：

- mihomo：有没有二次解析、IP 是否一致，取决于两份配置是否碰巧一致。
- 新设计：只有一份分流表，并且记录了 IP 的来源。默认会复用；只有你明确要求时才会重新解析；设置 `reuse: always` 可以保证 IP 永远一致。
