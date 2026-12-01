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
    @Published private(set) var error: String?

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
    func clear() async {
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
                error = nil
            } catch {
                self.error = error.localizedDescription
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

    private func pollLive() async {
        guard vpn.status == .connected else {
            error = "隧道没有运行，看「文件」里的告警和生命周期"
            return
        }
        guard incompatible != vpn.connectionEpoch else { return }
        let epoch = vpn.connectionEpoch
        for _ in 0..<Self.pagesPerRound {
            let since = next
            let result: TunnelResult
            do {
                result = try await vpn.request(.logs(since: since, limit: Self.pageSize), run: nil, timeout: 8)
            } catch {
                guard current(.live) else { return }
                let failure = error as? TunnelFailure ?? TunnelFailure(.transport, error.localizedDescription)
                if failure.kind == .unsupported { incompatible = epoch }
                self.error = failure.message
                return
            }
            // 等回复期间轮询停了（之后可能又开了一轮）、进了后台、暂停、换了来源：这一页作废
            guard current(.live) else { return }
            guard case .logs(let process, let page) = result else {
                error = "扩展的回复不对，重新连接一次 VPN"
                return
            }
            // 换了扩展进程：游标作废，从 0 读（这一页按旧游标读的，丢掉）
            if process != self.process {
                self.process = process
                next = 0
                records = []
                gap = false
                if since != 0 { continue }
            }
            // 第一次读本来就只有保留着的，不算缺
            if page.gap, since != 0 { gap = true }
            // 清空了显示之后读回来的还要：清空只是显示的起点，游标照常前进
            records.append(contentsOf: page.records)
            if records.count > Self.keep { records.removeFirst(records.count - Self.keep) }
            next = page.next
            if !page.more { break }
        }
        error = nil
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
            error = nil
        } catch {
            guard current(.file) else { return }
            self.error = error.localizedDescription
        }
    }
}
