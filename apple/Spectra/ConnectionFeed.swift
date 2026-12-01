import Foundation

/// 一条连接的身份：连接的 id 只在一次运行里不重复。界面上的行、详情页、关闭命令都带着它，
/// 换了运行之后旧界面上的操作不会落到新运行的同号连接上。
struct ConnectionKey: Hashable {
    let run: UUID
    let id: UInt64
}

/// 连接页的数据（docs/design/connections.md 第 4 节）：按游标从扩展拉连接表，在 App 里拼出活跃的和最近关闭的。
/// 隧道连着、App 在前台、有页面在看时每秒拉一轮。所有窗口共用一个。
@MainActor
final class ConnectionFeed: ObservableObject {
    /// 活跃的连接，新的在前。
    @Published private(set) var active: [Connection] = []
    /// 最近关闭的，按读到的先后（关闭的先后），新关的在前，最多 `historyLimit` 条。
    @Published private(set) var closed: [Connection] = []
    /// 有关闭记录没读到（扩展那边已经挤掉了）：最近关闭的不完整。
    @Published private(set) var historyGap = false
    /// 最近一轮没读成（保留上一次的数据）。
    @Published private(set) var syncError: String?
    /// 关闭连接的结果。
    @Published private(set) var actionError: String?
    /// 活跃连接的速度：相邻两轮的计数相减，除以内核取数的时间差。刚出现的、漏了一轮的没有。
    @Published private(set) var speeds: [UInt64: TrafficSpeed] = [:]

    /// 一次最多读几条、一轮最多连读几页（读不完等下一轮，见 docs/design/connections.md 第 4 节）。
    private static let pageSize = 64
    private static let pagesPerRound = 8
    private static let historyLimit = 256

    /// 现在显示的是哪一次运行的连接表。游标属于它。
    @Published private(set) var run: UUID?

    private let vpn: TunnelController
    private lazy var poller = Poller(every: .seconds(1)) { [weak self] in await self?.poll() }
    private var next: UInt64 = 0
    private var rows: [UInt64: Connection] = [:]
    /// 上一轮的活跃名单：内核取数的时间（毫秒）和各条的计数。
    private var lastTraffic: (sampled: UInt64, traffic: [UInt64: ConnectionTraffic])?
    /// 两轮（按内核取数的时间）隔得比这久就不算速度。
    private static let maxGap: UInt64 = 3000
    /// 现在显示的是哪一次连接的（`TunnelController.connectionEpoch`）。
    private var epoch: Int?
    /// 扩展的协议版本和 App 不同（App 更新了、扩展还是旧的）：重连之前不再拉，拉也是白拉。
    /// 记着是哪一次连接上发现的（`TunnelController.connectionEpoch`），重连之后就不算了。
    private var incompatible: Int?

    init(vpn: TunnelController) {
        self.vpn = vpn
    }

    /// 页面的 `.task` 里调，见 `Poller.watch`。
    func watch() async {
        await poller.watch()
    }

    /// 某一条现在的样子（活跃的或者最近关闭的）。不是现在这次运行的没有。
    func connection(_ key: ConnectionKey) -> Connection? {
        guard key.run == run else { return nil }
        return rows[key.id] ?? closed.first { $0.id == key.id }
    }

    // MARK: 读

    private func poll() async {
        guard vpn.isForeground else { return }
        guard vpn.status == .connected else { return reset(run: nil) }
        let epoch = vpn.connectionEpoch
        // 换了一次连接：上一次的马上不算了，不等这次读到
        if epoch != self.epoch {
            self.epoch = epoch
            reset(run: nil)
        }
        guard incompatible != epoch else { return }
        // 读到一半出错也把读到的显示出来
        defer { publish() }
        var pages = 0
        while pages < Self.pagesPerRound {
            let since = next
            let result: TunnelResult
            do {
                // 每轮第一页要活跃名单：校准字节、去掉已经关了的
                result = try await vpn.request(
                    .connections(since: since, limit: Self.pageSize, active: pages == 0), run: nil, timeout: 8
                )
            } catch {
                guard current(epoch) else { return }
                let failure = error as? TunnelFailure ?? TunnelFailure(.transport, error.localizedDescription)
                if failure.kind == .unsupported { incompatible = epoch }
                syncError = failure.message
                // 这一轮没拿到名单：手上的速度是上一轮的，不能当成现在的
                if pages == 0 { speeds = [:] }
                return
            }
            // 等回复期间页面都走了（之后可能又开了一轮）、进了后台、断开重连了：这一轮作废
            guard current(epoch) else { return }
            guard case .connections(let info, let page) = result else {
                syncError = "扩展的回复不对，重新连接一次 VPN"
                return
            }
            // 等回复期间断开了：不能盖掉离线的空页面
            guard vpn.status == .connected else { return reset(run: nil) }
            if info.id != run {
                reset(run: info.id)
                // 这一页是按上一次运行的游标读的，作废，从 0 重读
                if since != 0 { continue }
            }
            apply(page)
            // 第一次读（从 0 开始）本来就只能看到保留着的，不算缺。和游标一起记下：后面的页出错也不会漏报
            if page.gap, since != 0 { historyGap = true }
            pages += 1
            if !page.more { break }
        }
        syncError = nil
    }

    /// 这一轮还算不算数：轮询停了（任务取消）、进了后台、换了一次连接就不算。
    private func current(_ epoch: Int) -> Bool {
        !Task.isCancelled && vpn.isForeground && vpn.connectionEpoch == epoch
    }

    private func apply(_ page: ConnectionPage) {
        for connection in page.connections {
            if connection.phase == "closed" {
                rows[connection.id] = nil
                speeds[connection.id] = nil
                remember(connection)
            } else {
                rows[connection.id] = connection
            }
        }
        if let traffic = page.active {
            // 不在名单里的已经关了（关闭记录可能已经读到，也可能被挤掉了）
            let alive = Dictionary(uniqueKeysWithValues: traffic.map { ($0.id, $0) })
            rows = rows.filter { alive[$0.key] != nil }
            for (id, t) in alive where rows[id] != nil {
                rows[id]?.upload = t.upload
                rows[id]?.download = t.download
            }
            measure(alive, sampled: page.sampled)
        }
        next = page.next
    }

    /// 和上一轮的名单比，算出每条的速度。只用每轮第一页的名单（同一时刻取的），不用翻页时完整行里的字节。
    private func measure(_ traffic: [UInt64: ConnectionTraffic], sampled: UInt64) {
        // 迟到的旧名单直接丢掉
        if let last = lastTraffic, sampled <= last.sampled { return }
        defer { lastTraffic = (sampled, traffic) }
        guard let last = lastTraffic, sampled - last.sampled <= Self.maxGap else {
            speeds = [:]
            return
        }
        let interval = Double(sampled - last.sampled) / 1000
        var speeds: [UInt64: TrafficSpeed] = [:]
        for (id, t) in traffic {
            guard let before = last.traffic[id], t.upload >= before.upload else { continue }
            var download: Double?
            if let current = t.download, let previous = before.download, current >= previous {
                download = Double(current - previous) / interval
            }
            speeds[id] = TrafficSpeed(upload: Double(t.upload - before.upload) / interval, download: download)
        }
        self.speeds = speeds
    }

    /// 关闭行按关闭的先后到达，放在最前面。不按结束时间排：那是墙钟，可能被调。
    private func remember(_ connection: Connection) {
        closed.removeAll { $0.id == connection.id }
        closed.insert(connection, at: 0)
        if closed.count > Self.historyLimit { closed.removeLast(closed.count - Self.historyLimit) }
    }

    /// 活跃的按 id（打开的先后）排，新的在前。
    private func publish() {
        active = rows.values.sorted { $0.id > $1.id }
    }

    /// 换了运行（或者隧道不在运行）：之前的都不算了。
    private func reset(run: UUID?) {
        // 已经是这样了就不动（离线时每秒都会调到，不要每次都通知界面）
        if run == self.run, run != nil || (rows.isEmpty && closed.isEmpty) { return }
        self.run = run
        next = 0
        rows = [:]
        speeds = [:]
        lastTraffic = nil
        closed = []
        active = []
        historyGap = false
        syncError = nil
        actionError = nil
    }

    // MARK: 关闭

    func close(_ key: ConnectionKey) {
        send(.closeConnection(id: key.id), run: key.run) { accepted in
            accepted == 0 ? "这条连接已经结束了" : nil
        }
    }

    /// `run` 是用户看到"全部关闭"时显示的那次运行（弹确认框时取定）。
    func closeAll(run: UUID) {
        send(.closeAllConnections, run: run) { _ in nil }
    }

    /// 关闭请求带着点击时的运行：已经换了运行就不发（扩展也会核对）。不重发：结果未知时下一轮读到的就是现在的样子。
    private func send(_ command: TunnelCommand, run: UUID, message: @escaping (Int) -> String?) {
        guard run == self.run else { return }
        actionError = nil
        Task {
            let outcome: String?
            do {
                let result = try await vpn.request(command, run: run, timeout: 10)
                guard case .closing(let accepted) = result else { return }
                outcome = message(accepted)
            } catch {
                outcome = (error as? TunnelFailure)?.message ?? error.localizedDescription
            }
            // 期间换了运行：上一次运行的结果不显示在这一次上
            if run == self.run { actionError = outcome }
        }
    }
}
