import Foundation

// 连接表和日志缓冲的数据（docs/design/connections.md）：扩展从内核拿到 JSON 解成这些类型，放进 IPC 回复交给 App。
// 字段和 scepter_connections / scepter_logs 的 JSON 一一对应，见 ffi/include/scepter.h。

/// 一条连接（TCP 连接或 UDP flow），活跃的或者已经关闭的。
struct Connection: Codable, Equatable, Identifiable, Sendable {
    struct Resolved: Codable, Equatable, Sendable {
        let ips: [String]
        let server: String
    }

    let id: UInt64
    /// tcp 或 udp。
    let network: String
    let inbound: String
    let source: String
    /// 客户端要去的地址（反查、改写之前）。
    let destination: String
    /// 目标是 IP 时反查到、嗅出的域名，`domainSource` 是 fake-ip、hint，或者嗅出它的协议 tls、http、quic。
    let domain: String?
    let domainSource: String?
    /// 规则改写后的目标。
    let override: String?
    /// 路由时为了匹配 IP 规则解析到的地址，不一定是实际连的。
    let resolved: Resolved?
    /// 命中的规则：`#序号 条件`、`final` 或内置的 `system-dns`。路由之前没有。
    let rule: String?
    /// 分组从外到内，最后是节点；劫持的 DNS 是 hijack-dns；还没路由、路由失败时是空的。
    let chain: [String]
    /// 节点经过的 detour 路径，每一跳是 `分组/…/节点`，从近到远（最后一跳是本机最先连的）。没有 detour 时没有这个字段。
    let via: [String]?
    /// ping 的 Echo ID（network 是 icmp 时才有）。
    let echoId: Int?
    var upload: UInt64
    /// nil：没法按这条连接算（共用通道的 UDP flow）。
    var download: UInt64?
    /// Unix 毫秒。
    let start: UInt64
    /// connecting、active 或 closed。
    let phase: String
    let end: UInt64?
    /// done、error、closed、idle、network-changed、reloaded、stopped。
    let reason: String?
    let error: String?
}

/// 活跃连接的 `[id, upload, download]`。
struct ConnectionTraffic: Codable, Equatable, Sendable {
    let id: UInt64
    let upload: UInt64
    let download: UInt64?

    init(from decoder: Decoder) throws {
        var container = try decoder.unkeyedContainer()
        id = try container.decode(UInt64.self)
        upload = try container.decode(UInt64.self)
        download = try container.decodeIfPresent(UInt64.self)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.unkeyedContainer()
        try container.encode(id)
        try container.encode(upload)
        if let download { try container.encode(download) } else { try container.encodeNil() }
    }
}

/// 一次读连接表的结果（docs/design/connections.md 第 4 节）。
struct ConnectionPage: Codable, Sendable {
    /// 打开、更新、关闭了的连接（各自最新的样子），按序号从小到大。
    let connections: [Connection]
    let next: UInt64
    /// 还没读完，马上再读一次。
    let more: Bool
    /// since 之后有关闭记录被挤掉了。
    let gap: Bool
    /// 读的时候这次运行开始多久了（单调时钟，毫秒）：`active` 的计数是这时取的。
    let sampled: UInt64
    /// 要了才有：这时所有活跃连接的计数，按 id 排。
    let active: [ConnectionTraffic]?
}

struct LogRecord: Codable, Equatable, Identifiable, Sendable {
    let seq: UInt64
    /// Unix 毫秒。
    let time: UInt64
    /// error、warn、info、debug、trace。
    let level: String
    let message: String

    var id: UInt64 { seq }
}

/// 一次读日志缓冲的结果。
struct LogPage: Codable, Sendable {
    let records: [LogRecord]
    let next: UInt64
    let gap: Bool
    let more: Bool
}

/// 首页流量图的一页（scepter_traffic 的 JSON，docs/design/connections.md 第 7 节）。
struct TrafficPage: Codable, Sendable {
    /// 覆盖的秒是 `[from, to)`（这次运行开始后的秒号，含设备睡眠），都已经结束、不会再变。`to` 是读的时候正在记的
    /// 这一秒，下一次当 `since` 传回去。`from` 等于传的 `since` 是增量；不等于是最近 120 秒的全量，整个替换，
    /// `from` 之前的不知道，不能当成 0。
    let from: UInt64
    let to: UInt64
    /// 范围里有流量的秒，从小到大。范围里没列出来的秒是 0。
    let buckets: [TrafficBucket]
    /// 这次运行一共的上行、下行字节（客户端这一侧，含已经关闭的连接和不属于哪条连接的流量）。
    let upload: UInt64
    let download: UInt64
    /// 现在的 TCP 连接数加 UDP flow 数。
    let connections: Int
    /// 读的时候这次运行开始了多少毫秒，和 `to` 同一次取的（`sampledMs / 1000 == to`）：App 拿它对准下一个整秒去读、
    /// 把内核的秒换算到自己的时钟上画平滑的图。内核没取到时间时没有。
    let sampledMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case from, to, buckets, upload, download, connections
        case sampledMs = "sampled_ms"
    }
}

/// 流水账里的一秒，JSON 是 `[秒号, 上行字节, 下行字节]`。不是三个数的整页解不开（不能把它当成 0、推进游标）。
struct TrafficBucket: Codable, Sendable {
    let second: UInt64
    let upload: UInt64
    let download: UInt64

    init(from decoder: Decoder) throws {
        var container = try decoder.unkeyedContainer()
        second = try container.decode(UInt64.self)
        upload = try container.decode(UInt64.self)
        download = try container.decode(UInt64.self)
        guard container.isAtEnd else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "流量的一秒应该正好是三个数")
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.unkeyedContainer()
        try container.encode(second)
        try container.encode(upload)
        try container.encode(download)
    }
}
