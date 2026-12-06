import Foundation

/// 日志页的数据（docs/design/connections.md 第 5 节），两个来源：
/// - 实时：隧道连着时经 IPC 按游标读扩展进程的日志缓冲（内核的全部日志），每秒一轮；
/// - 文件：App Group 里的日志文件，只有告警、错误和扩展的生命周期，隧道没在运行时（启动失败、被系统停掉）也能看。
/// 所有窗口共用一个。
@MainActor
final class LogFeed: ObservableObject {
    enum Source: Hashable { case live, file }

    @Published var source = Source.live
    @Published var paused = false
    /// 实时日志，旧的在前，最多 `keep` 条。
    @Published private(set) var records: [LogRecord] = []
    /// 有日志没读到（扩展那边已经挤掉了）。
    @Published private(set) var gap = false
    @Published private(set) var fileText = ""
    /// 两个来源各自的错误：一边读失败不显示在另一边。
    @Published private(set) var liveError: String?
    @Published private(set) var fileError: String?

    private static let pageSize = 500
    private static let pagesPerRound = 4
    private static let keep = 3000

    private let vpn: TunnelController
    private lazy var poller = Poller(every: .seconds(1)) { [weak self] in await self?.poll() }
    /// 游标属于扩展进程（日志缓冲是进程级的）。
    private var process: UUID?
    private var next: UInt64 = 0
    /// 清空的次数：清空之前发出、之后才读回来的内容不显示。
    private var clears = 0
    /// 扩展的协议版本和 App 不同：重连之前不再拉实时日志。
    /// 记着是哪一次连接上发现的（`TunnelController.connectionEpoch`），重连之后就不算了。
    private var incompatible: Int?

    init(vpn: TunnelController) {
        self.vpn = vpn
    }

    func watch() async {
        await poller.watch()
    }

    /// 实时：只清掉显示的（扩展里的缓冲不动，之后的接着显示）。文件：删掉文件里的内容。
    /// `source` 是点「清空」时显示的来源。
    func clear(_ source: Source) async {
        clears += 1
        switch source {
        case .live:
            records = []
            gap = false
        case .file:
            do {
                try await withBackgroundTime { gate in
                    try LogFile.clear(at: AppGroup.file(AppGroup.logFile), gate: gate)
                }.get()
                fileText = ""
                fileError = nil
            } catch {
                fileError = error.localizedDescription
            }
        }
    }

    private func poll() async {
        guard vpn.isForeground, !paused else { return }
        switch source {
        case .live: await pollLive()
        case .file: await pollFile()
        }
    }

    /// 一轮实时日志读到的：读完一起交给界面（`commit`）。
    private struct Round {
        var process: UUID?
        var next: UInt64
        var records: [LogRecord] = []
        var gap = false
        /// 读到过这个进程的至少一页：换了进程时，没读到新进程从 0 开始的那页就不能换掉显示的。
        var read = false
    }

    private func pollLive() async {
        // 没在运行时的提示由页面按状态显示（LogView），这里不写进错误：写进去就要等下一次读成功才消失
        guard vpn.status == .connected, incompatible != vpn.connectionEpoch else { return }
        let epoch = vpn.connectionEpoch
        var round = Round(process: process, next: next)
        for _ in 0..<Self.pagesPerRound {
            let since = round.next
            let result: TunnelResult
            do {
                result = try await vpn.request(.logs(since: since, limit: Self.pageSize), run: nil, timeout: 8)
            } catch {
                guard current(.live) else { return }
                let failure = error as? TunnelFailure ?? TunnelFailure(.transport, error.localizedDescription)
                if failure.kind == .unsupported { incompatible = epoch }
                liveError = failure.message
                return commit(round, complete: false)
            }
            // 等回复期间轮询停了（之后可能又开了一轮）、进了后台、暂停、换了来源：这一页作废
            guard current(.live) else { return }
            guard case .logs(let process, let page) = result else {
                liveError = "扩展的回复不对，重新连接一次 VPN"
                return commit(round, complete: false)
            }
            // 换了扩展进程：游标作废，从 0 读（这一页按旧游标读的，丢掉）。读到的整批换掉显示的（见 commit）
            if process != round.process {
                round = Round(process: process, next: 0)
                if since != 0 { continue }
            }
            // 第一次读本来就只有保留着的，不算缺
            if page.gap, since != 0 { round.gap = true }
            round.records.append(contentsOf: page.records)
            round.next = page.next
            round.read = true
            if !page.more { break }
        }
        liveError = nil
        commit(round, complete: true)
    }

    /// 把一轮读到的交给界面，游标跟着一起前进。同一个扩展进程：接在显示的后面（清空了显示之后读回来的也要：
    /// 清空只是显示的起点）。换了扩展进程：整批换掉显示的，中间不出现空白；读到一半出错就不换，下一轮从头再读。
    private func commit(_ round: Round, complete: Bool) {
        let replacing = round.process != process
        if replacing && !(complete && round.read) { return }
        var records = replacing ? round.records : self.records + round.records
        if records.count > Self.keep { records.removeFirst(records.count - Self.keep) }
        process = round.process
        next = round.next
        self.records = records
        gap = (replacing ? false : gap) || round.gap
    }

    /// 这一轮还算不算数。
    private func current(_ source: Source) -> Bool {
        !Task.isCancelled && vpn.isForeground && !paused && self.source == source
    }

    private func pollFile() async {
        let clears = clears
        do {
            let text = try await withBackgroundTime { gate in
                try LogFile.tail(at: AppGroup.file(AppGroup.logFile), gate: gate)
            }.get()
            guard clears == self.clears, current(.file) else { return }
            fileText = text
            fileError = nil
        } catch {
            guard current(.file) else { return }
            fileError = error.localizedDescription
        }
    }
}
