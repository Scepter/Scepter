import CryptoKit
import Foundation

// App 和扩展之间的消息协议（docs/design/app-ipc.md 第 3 节）。两端编进同一份源码，JSON 编码。

enum TunnelIPC {
    /// 协议版本。App 更新后旧的扩展进程会一直跑到隧道重启，两边版本不同是正常情况：扩展回 `unsupported`。
    /// 2：加了连接表、日志和流量（docs/design/connections.md）。
    /// 3：加了出站模式（docs/design/mode.md）。
    /// 4：流量图改成读内核按秒的流水账（`traffic`，替换了 `stats`），离开首页、App 在后台期间也连续。
    /// 5：测速可以只测一个成员。旧的扩展不认识 `member`，会当成测整组，所以要换版本。
    /// 6：加了重载配置（docs/design/reload.md）。
    /// 7：加了规则集的状态和更新（docs/design/rule-set.md 7.5）。
    static let version = 7
}

/// 扩展每次成功启动内核、重载配置时生成，停止时丢掉。带状态的回复都带着它。
/// 只用 `id` 判断是不是同一次运行；`started` 是墙钟，只用于显示，不用来比较新旧（时钟可能被调）。
struct RunInfo: Codable, Equatable, Sendable {
    let id: UUID
    let started: Date
    /// 这次运行用的配置内容的 SHA-256：和磁盘上的不一样时，新配置还没用上（重载，或者下次启动使用）。
    let configDigest: Data
}

/// 先解的最小信封：版本对不上（或者正文解不开）时也能拿到 id、按版本回复（docs/design/app-ipc.md 3.1）。
struct TunnelEnvelope: Codable, Sendable {
    /// 没有这个字段的是协议版本 1 之前的扩展（回复里没有信封）。
    let version: Int?
    let id: UInt64?
}

/// App 经 sendProviderMessage 发给扩展的请求。
struct TunnelRequest: Codable, Sendable {
    var version = TunnelIPC.version
    /// App 内单调递增，只用于日志关联。
    let id: UInt64
    /// App 认为扩展正在跑的那一次运行。有副作用的命令必须带，扩展核对不上就不执行。
    let run: UUID?
    let command: TunnelCommand
}

enum TunnelCommand: Codable, Sendable {
    /// 读全量分组快照（带着出站模式）。
    case groups
    /// 切换 selector，回复切换、保存的结果和之后取的一份快照。
    case select(group: String, member: String)
    /// 切换出站模式，回复同 `select`。
    case setMode(OutboundMode)
    /// 测一轮分组，`member` 不是 nil 时只测这一个直接成员。测完（或者中断）才回复，测完时带新的快照。
    case probe(group: String, member: String?)
    /// 读连接表 `since` 之后的变化，`active` 时附上所有活跃连接的计数（docs/design/connections.md 第 4 节）。
    case connections(since: UInt64, limit: Int, active: Bool)
    /// 请求关闭一条连接。受理不等于已经关闭。
    case closeConnection(id: UInt64)
    /// 请求关闭现在所有的连接。
    case closeAllConnections
    /// 读扩展进程的日志缓冲 `since` 之后的日志。
    case logs(since: UInt64, limit: Int)
    /// 重读配置文件并换上（docs/design/reload.md），换好了才回复新的运行的快照。新加的规则集换上以后再下载。
    case reload
    /// 读远程规则集的状态。
    case ruleSets
    /// 更新一份远程规则集，nil 是全部。受理就回复，进度和结果再读 `ruleSets`。
    case updateRuleSets(tag: String?)
    /// 读首页流量图的数据：内核按秒的流水账里 `since`（上一次的 `to`）之后已经结束的秒和现在的累计
    /// （docs/design/connections.md 第 7 节）。游标属于请求带的 `run`：和现在这次运行对不上时扩展当成第一次读。
    case traffic(since: UInt64?)

    /// 有副作用：必须带 run。
    var mutates: Bool {
        switch self {
        case .groups, .connections, .logs, .traffic, .ruleSets: false
        case .select, .setMode, .probe, .closeConnection, .closeAllConnections, .reload, .updateRuleSets: true
        }
    }

    /// 日志里的名字（不带分组、成员名）。
    var name: String {
        switch self {
        case .groups: "groups"
        case .select: "select"
        case .setMode: "setMode"
        case .probe: "probe"
        case .connections: "connections"
        case .closeConnection: "closeConnection"
        case .closeAllConnections: "closeAllConnections"
        case .logs: "logs"
        case .reload: "reload"
        case .ruleSets: "ruleSets"
        case .updateRuleSets: "updateRuleSets"
        case .traffic: "traffic"
        }
    }
}

struct TunnelReply: Codable, Sendable {
    var version = TunnelIPC.version
    let id: UInt64
    let result: TunnelResult
}

enum TunnelResult: Codable, Sendable {
    case groups(GroupsSnapshot)
    /// 切换（分组或者出站模式）已经生效。`saveError` 不为空时没能写进文件，下次启动不会用这个选择。
    /// `snapshot` 是切换、保存之后取的一次采样（取不到时是 nil）：外层自动分组由内核异步重新算，可能还没跟上。
    case selected(snapshot: GroupsSnapshot?, saveError: String?)
    /// 连接表的一页，属于 `run` 这次运行（游标也属于它）。
    case connections(run: RunInfo, page: ConnectionPage)
    /// 关闭请求受理了几条（单条的是 0 或 1：0 是它已经不活跃了）。
    case closing(accepted: Int)
    /// 日志的一页。日志缓冲属于扩展进程，不属于某次运行：`process` 换了，游标就作废了，从 0 读。
    case logs(process: UUID, page: LogPage)
    /// 流量图的一页，属于 `run` 这次运行（游标、秒号、字节数都从这次运行开始算）。
    case traffic(run: RunInfo, page: TrafficPage)
    /// 远程规则集现在的状态，按配置里的顺序。
    case ruleSets(run: RunInfo, items: [RuleSetState])
    case failure(TunnelFailure)
}

/// 扩展在一次运行里的全量分组快照，和同一时刻的出站模式。
struct GroupsSnapshot: Codable, Sendable {
    let run: RunInfo
    /// 这次运行里扩展每取一次快照就加一（都在扩展的串行队列上取）。只在同一次运行里比较，越大越新。
    let revision: UInt64
    let groups: [GroupState]
    let mode: ModeState
}

struct TunnelFailure: Codable, Error, LocalizedError, Sendable {
    enum Kind: String, Codable, Sendable {
        /// 扩展里没有运行中的内核。
        case notRunning
        /// 命令带的 run 不是现在这一次，没有执行。
        case staleRun
        /// 协议版本不同或者解不开。
        case unsupported
        /// 请求不合法（成员不存在、分组不能切换、名字里有 NUL、模式不认识）。
        case invalid
        /// 内核返回的错误。
        case kernel
        /// 重载：改动里有要重新连接才能生效的，现在的没动。
        case restartRequired
        /// 长操作没做完就停了。
        case interrupted
        /// App 一侧：没发出去（`sendProviderMessage` 抛错）。扩展肯定没收到，命令没有执行。
        case unsent
        /// App 一侧：扩展没有回复（回调 nil）、超时。扩展可能已经执行了：命令的结果未知。
        case transport
        /// App 一侧：没发出去，系统说 VPN 配置过时了（`NEVPNError.configurationStale`），要重读。
        case staleConfiguration
    }

    let kind: Kind
    let message: String

    init(_ kind: Kind, _ message: String) {
        self.kind = kind
        self.message = message
    }

    var errorDescription: String? { message }

    /// 只读请求遇到它可以再试一次。
    var isTransient: Bool { [.transport, .unsent, .staleConfiguration, .notRunning].contains(kind) }
}

/// 配置内容的摘要，App（判断新配置是否在用、校验预选）和扩展（RunInfo）用同一个函数。
func configDigest(_ data: Data) -> Data {
    Data(SHA256.hash(data: data))
}
