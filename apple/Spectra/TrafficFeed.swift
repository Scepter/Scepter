import Foundation

/// 速度，字节每秒。`download` 为 nil：没法算（共用通道的 UDP flow）。
struct TrafficSpeed: Equatable {
    let upload: Double
    let download: Double?
}

/// 流量图上的一个点：上一次读数到这一次的平均速度。
struct TrafficPoint: Identifiable {
    let id: Int
    /// 这次运行开始多少秒时取的数（内核的单调时钟，`uptimeMs`），图的横轴。
    let time: Double
    let upload: Double
    let download: Double
    /// 连续的一段。中间漏了读数（页面没在看、进了后台、读失败）就换一段，图上断开，不把缺的画成 0。
    let segment: Int
}

/// 首页的速度和流量图的数据（docs/design/connections.md 第 7 节）：首页看得见时每秒读一次内核的计数，
/// 两次读数的字节差除以内核取数的时间差就是速度。所有窗口共用一个，只发一份请求。
/// 图上只有 App 实际看到的那段时间：页面不在看时不读，那段是缺口。同一次运行的图和累计在连接中、重新连接期间保留，
/// 换了运行、确认没在运行才清空。
@MainActor
final class TrafficFeed: ObservableObject {
    /// 最近一次的速度。刚开始、刚断开过时没有。
    @Published private(set) var speed: TrafficSpeed?
    /// 最近一次的读数（这次运行一共的字节数等）。
    @Published private(set) var stats: KernelStats?
    /// 最近 `window` 秒的点，旧的在前。
    @Published private(set) var points: [TrafficPoint] = []
    /// 最近一次读数的内核时间（秒）：图显示 `latest - window ... latest`。
    @Published private(set) var latest = 0.0
    @Published private(set) var error: String?

    /// 图上显示多久。
    static let window = 60.0
    /// 两次读数（按内核取数的时间）隔得比这久（漏了读数）就不算速度，图上断开。
    private static let maxGap: UInt64 = 3000

    private let vpn: TunnelController
    private lazy var poller = Poller(every: .seconds(1)) { [weak self] in await self?.poll() }
    /// 读数属于哪一次运行、哪一次连接：换了就清空重来。
    private var run: UUID?
    /// 手上的读数属于哪一次连接（`TunnelController.connectionEpoch`）。首页不在看时不读，
    /// 重连后回到首页的第一帧只能显示和现在这次连接对得上的。
    private(set) var epoch: Int?
    /// 上一次的读数。
    private var last: KernelStats?
    private var segment = 0
    /// 上一次开始读的时间（App 这边的时钟）。
    private var polled: ContinuousClock.Instant?
    private var nextID = 0
    /// 扩展的协议版本和 App 不同时是哪一次连接（`TunnelController.connectionEpoch`）：重连之前不再读。
    private var incompatible: Int?

    init(vpn: TunnelController) {
        self.vpn = vpn
    }

    func watch() async {
        await poller.watch()
    }

    private func poll() async {
        guard vpn.isForeground else { return }
        if vpn.confirmedOffline { return reset(run: nil, epoch: nil) }
        // 重新连接、断开中：保留同一次运行的，速度不再是现在的
        guard vpn.status == .connected else {
            if speed != nil { speed = nil }
            return
        }
        // 隔了很久才又读（从后台回来、页面刚出现）：手上的速度是很久以前的，读到新的之前不显示
        let now = ContinuousClock.now
        if let polled, now - polled > .milliseconds(Self.maxGap), speed != nil { speed = nil }
        polled = now
        let epoch = vpn.connectionEpoch
        // 换了一次连接（中间离线过）：上一次的读数马上不算了，不等这次读到（读失败时也不能把旧的当成这次的显示）
        if epoch != self.epoch { reset(run: nil, epoch: epoch) }
        guard incompatible != epoch else { return }
        let result: TunnelResult
        do {
            result = try await vpn.request(.stats, run: nil, timeout: 8)
        } catch {
            guard current(epoch) else { return }
            let failure = error as? TunnelFailure ?? TunnelFailure(.transport, error.localizedDescription)
            if failure.kind == .unsupported { incompatible = epoch }
            self.error = failure.message
            speed = nil
            return
        }
        // 等回复期间轮询停了、进了后台、断开重连了：这次读数作废
        guard current(epoch), case .stats(let info, let stats) = result else { return }
        error = nil
        if info.id != run { reset(run: info.id, epoch: epoch) }
        add(stats)
    }

    private func current(_ epoch: Int) -> Bool {
        !Task.isCancelled && vpn.isForeground && vpn.status == .connected && vpn.connectionEpoch == epoch
    }

    private func add(_ stats: KernelStats) {
        // 迟到的旧读数（内核时间没往前走）直接丢掉
        if let last, stats.uptimeMs <= last.uptimeMs { return }
        let time = Double(stats.uptimeMs) / 1000
        defer {
            self.stats = stats
            last = stats
            latest = time
            points.removeAll { $0.time < time - Self.window }
        }
        // 能和上一次相减的才算速度：没漏读数、计数没变小（变小只能是读数乱了，重新起基线）
        guard let last, stats.uptimeMs - last.uptimeMs <= Self.maxGap,
              stats.upload >= last.upload, stats.download >= last.download else {
            segment += 1
            speed = nil
            return
        }
        let interval = Double(stats.uptimeMs - last.uptimeMs) / 1000
        let upload = Double(stats.upload - last.upload) / interval
        let download = Double(stats.download - last.download) / interval
        speed = TrafficSpeed(upload: upload, download: download)
        nextID += 1
        points.append(TrafficPoint(id: nextID, time: time, upload: upload, download: download, segment: segment))
    }

    /// 换了运行（或者隧道不在运行）：之前的读数都不算了。
    private func reset(run: UUID?, epoch: Int?) {
        if run == self.run, epoch == self.epoch, last == nil { return }
        self.run = run
        self.epoch = epoch
        last = nil
        speed = nil
        stats = nil
        error = nil
        points = []
        latest = 0
        segment += 1
    }
}
