import Foundation

/// 一条连接的身份：连接的 id 只在一次运行里不重复。界面上的行、详情页、关闭命令都带着它，
/// 换了运行之后旧界面上的操作不会落到新运行的同号连接上。
struct ConnectionKey: Hashable {
    let run: UUID
    let id: UInt64
}

/// 连接页的数据（docs/design/connections.md 第 4 节）：按游标从扩展拉连接表，在 App 里拼出活跃的和最近关闭的。
/// 隧道连着、App 在前台、有页面在看时每秒拉一轮。所有窗口共用一个。
///
/// 界面看到的（`active`、`closed`、`speeds`、`historyGap`、`run`）一轮读完才一起发布：换了运行时在后面从 0 读，
/// 这一轮读完一次换掉，中间不出现空列表（没读到底的接着在下一轮补上）。连接中、重新连接、断开中保留上一次的，
/// 确认没在运行才清空。`epoch` 是发布的这份属于哪一次连接：页面只显示和现在这次连接对得上的。
@MainActor
final class ConnectionFeed: ObservableObject {
    /// 活跃的连接，新的在前。
    @Published private(set) var active: [Connection] = []
    /// 最近关闭的，按读到的先后（关闭的先后），新关的在前，最多 `historyLimit` 条。
    @Published private(set) var closed: [Connection] = []
    /// 有关闭记录没读到（扩展那边已经挤掉了）：最近关闭的不完整。
    @Published private(set) var historyGap = false
    /// 读到了表的最后（上一轮最后一页没有更多）：这时活跃和最近关闭里都没有的连接才算确实不在了。
    @Published private(set) var caughtUp = false
    /// 最近一轮没读成（保留上一次的数据）。
    @Published private(set) var syncError: String?
    /// 关闭连接的结果。
    @Published private(set) var actionError: String?
    /// 活跃连接的速度：相邻两轮的计数相减，除以内核取数的时间差。刚出现的、漏了一轮的没有。
    @Published private(set) var speeds: [UInt64: TrafficSpeed] = [:]

    /// 正在拼的（发布之前）。
    private var draft = Draft()

    private struct Draft {
        var run: UUID?
        var rows: [UInt64: Connection] = [:]
        var closed: [Connection] = []
        var speeds: [UInt64: TrafficSpeed] = [:]
        var gap = false
        var caughtUp = false
        /// 读到过 `run` 的至少一页：换了运行时，没读到新运行的页就不换掉显示的。
        var read = false
    }

    /// 一次最多读几条、一轮最多连读几页（读不完等下一轮，见 docs/design/connections.md 第 4 节）。
    private static let pageSize = 64
    private static let pagesPerRound = 8
    private static let historyLimit = 256

    /// 现在显示的是哪一次运行的连接表。
    @Published private(set) var run: UUID?
    /// 发布的这份属于哪一次连接（`TunnelController.connectionEpoch`）。页面不在看时不读，重连后回到页面的第一帧
    /// 不能把上一次连接的表当成现在的。
    @Published private(set) var epoch: Int?

    private let vpn: TunnelController
    private lazy var poller = Poller(every: .seconds(1)) { [weak self] in await self?.poll() }
    /// 游标，属于 `draft.run`。
    private var next: UInt64 = 0
    /// 上一轮的活跃名单：内核取数的时间（毫秒）和各条的计数。
    private var lastTraffic: (sampled: UInt64, traffic: [UInt64: ConnectionTraffic])?
    /// 两轮（按内核取数的时间）隔得比这久就不算速度。
    private static let maxGap: UInt64 = 3000
    /// 正在读的是哪一次连接的。
    private var readingEpoch: Int?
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

    enum Lookup {
        case found(Connection)
        /// 还不能确定：关闭记录可能在没读到的页里、隧道正在重新连接。详情页保持上一次的样子。
        case unresolved
        /// 确实不在了：换了一次运行、确认没在运行，或者读到了表的最后也没有它（被挤出了最近关闭）。
        case gone
    }

    /// 显示的这份属于现在这次连接（重连后、确认离线后都不是）。列表、计数、关闭、详情都按它。
    var isCurrent: Bool { epoch == vpn.connectionEpoch && !vpn.confirmedOffline }

    /// 某一条现在的样子（活跃的或者最近关闭的）。
    func connection(_ key: ConnectionKey) -> Lookup {
        if vpn.confirmedOffline { return .gone }
        // 重连了、新的一轮还没读完：还不能说它不在了
        guard isCurrent else { return .unresolved }
        if key.run == run {
            if let found = active.first(where: { $0.id == key.id }) ?? closed.first(where: { $0.id == key.id }) {
                return .found(found)
            }
            return caughtUp ? .gone : .unresolved
        }
        return run != nil ? .gone : .unresolved
    }

    // MARK: 读

    private func poll() async {
        guard vpn.isForeground else { return }
        // 确认没在运行才清空；连接中、重新连接、断开中保留上一次的（运行没换的话，连上后接着游标读）
        if vpn.confirmedOffline { return clear() }
        guard vpn.status == .connected else { return }
        let epoch = vpn.connectionEpoch
        // 换了一次连接（中间离线过）：从头读，读完再换掉显示的
        if epoch != readingEpoch {
            readingEpoch = epoch
            restart(run: nil)
        }
        guard incompatible != epoch else { return }
        // 读到一半出错也把读到的显示出来（还在从头读另一次运行时不发布，见 publish）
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
                if pages == 0 { draft.speeds = [:] }
                return
            }
            // 等回复期间页面都走了（之后可能又开了一轮）、进了后台、断开重连了：这一轮作废
            guard current(epoch) else { return }
            guard case .connections(let info, let page) = result else {
                syncError = "扩展的回复不对，重新连接一次 VPN"
                return
            }
            // 等回复期间断开了：这一页不算，保留显示的
            guard vpn.status == .connected else { return }
            if info.id != draft.run {
                restart(run: info.id)
                // 这一页是按上一次运行的游标读的，作废，从 0 重读
                if since != 0 { continue }
            }
            apply(page)
            draft.read = true
            // 第一次读（从 0 开始）本来就只能看到保留着的，不算缺。和游标一起记下：后面的页出错也不会漏报
            if page.gap, since != 0 { draft.gap = true }
            pages += 1
            draft.caughtUp = !page.more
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
                draft.rows[connection.id] = nil
                draft.speeds[connection.id] = nil
                remember(connection)
            } else {
                draft.rows[connection.id] = connection
            }
        }
        if let traffic = page.active {
            // 不在名单里的已经关了（关闭记录可能已经读到，也可能被挤掉了）
            let alive = Dictionary(uniqueKeysWithValues: traffic.map { ($0.id, $0) })
            draft.rows = draft.rows.filter { alive[$0.key] != nil }
            for (id, t) in alive where draft.rows[id] != nil {
                draft.rows[id]?.upload = t.upload
                draft.rows[id]?.download = t.download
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
            draft.speeds = [:]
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
        draft.speeds = speeds
    }

    /// 关闭行按关闭的先后到达，放在最前面。不按结束时间排：那是墙钟，可能被调。
    private func remember(_ connection: Connection) {
        draft.closed.removeAll { $0.id == connection.id }
        draft.closed.insert(connection, at: 0)
        if draft.closed.count > Self.historyLimit { draft.closed.removeLast(draft.closed.count - Self.historyLimit) }
    }

    /// 把这一轮拼好的一起交给界面。活跃的按 id（打开的先后）排，新的在前。
    private func publish() {
        // 换了运行、还没读到新运行的任何一页（重读失败、被取消）：不拿空表换掉显示的
        guard draft.run == run || draft.read else { return }
        if draft.run != run { actionError = nil }
        epoch = readingEpoch
        run = draft.run
        active = draft.rows.values.sorted { $0.id > $1.id }
        closed = draft.closed
        speeds = draft.speeds
        historyGap = draft.gap
        caughtUp = draft.caughtUp
    }

    /// 从头读（另一次运行，或者还不知道是哪次）：只清正在拼的，显示的等读完再换。
    private func restart(run: UUID?) {
        draft = Draft(run: run)
        next = 0
        lastTraffic = nil
    }

    /// 确认没在运行：清空显示的。已经是空的就不动（离线时每秒都会调到，不要每次都通知界面）。
    private func clear() {
        guard run != nil || draft.run != nil || !active.isEmpty || !closed.isEmpty else { return }
        restart(run: nil)
        draft.caughtUp = true
        draft.read = true  // 确认没在运行：空表就是真实的
        publish()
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
        // 显示的是这次运行、而且正在读的也还是它（换了运行时 draft 先知道）
        guard isCurrent, run == self.run, run == draft.run else { return }
        // 重新连接、断开中不知道连接还归不归这次运行：不发、也不排队（关闭不能迟到地落到别处），说一声
        guard vpn.status == .connected else {
            actionError = "隧道正在重新连接，稍后再试"
            return
        }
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
