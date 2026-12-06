import Combine
import Foundation

/// 速度，字节每秒。`download` 为 nil：没法算（连接页里共用通道的 UDP flow）。
struct TrafficSpeed: Equatable {
    let upload: Double
    let download: Double?
}

/// 流量图上的一个点：内核流水账里的一秒。
struct TrafficPoint: Identifiable {
    /// 这次运行开始后的秒号（同一次运行里不重复）。
    let id: UInt64
    /// 这一秒结束的时间（内核的秒，同 `TrafficFeed.latest` 的时间轴），图的横轴。点放在秒的末尾：
    /// 一秒的平均速度在这一秒结束之后才知道，这样右边缘不超过 `latest` 时，两头的点都是已知的。
    var time: Double { Double(id + 1) }
    let upload: Double
    let download: Double
}

/// 这次运行的累计和现在的连接数。
struct TrafficTotals {
    let upload: UInt64
    let download: UInt64
    let connections: Int
}

/// 内核的时钟换算到 App 的时钟：`at` 这一刻，内核是这次运行的第 `kernel` 秒（带小数）。
struct TrafficClock {
    let kernel: Double
    let at: ContinuousClock.Instant
    /// 定这个锚的那次请求的来回耗时：误差不超过它的一半。
    let rtt: Duration

    /// `instant` 这一刻内核是第几秒（带小数）。
    func kernelTime(at instant: ContinuousClock.Instant) -> Double {
        kernel + (instant - at).seconds
    }
}

/// 图的纵轴上限（字节每秒），上下行共用：有更高的点马上放大，低下去好几秒才慢慢缩回，不随每个点一胀一缩。
/// 变化时在 `duration` 里从 `from` 过渡到 `target`，画的时候按时间取。
struct TrafficScale {
    /// 没有流量时的上限：线贴在底部，不会把一点点流量放大成满格。
    static let floor = 16.0 * 1024
    static let duration = 0.4

    var from = floor
    var target = floor
    var changed: ContinuousClock.Instant?

    init() {}

    /// 直接定在 `value`，不过渡。
    init(at value: Double) {
        from = value
        target = value
    }

    /// 过渡完了的时刻（没在过渡时没有）。
    var settles: ContinuousClock.Instant? {
        changed.map { $0 + .milliseconds(Int(Self.duration * 1000)) }
    }

    func value(at instant: ContinuousClock.Instant) -> Double {
        guard let changed else { return target }
        let progress = min(max((instant - changed).seconds / Self.duration, 0), 1)
        // 先快后慢
        let eased = 1 - (1 - progress) * (1 - progress)
        return from + (target - from) * eased
    }

    mutating func move(to target: Double, at instant: ContinuousClock.Instant) {
        guard target != self.target else { return }
        from = value(at: instant)
        self.target = target
        changed = instant
    }
}

extension Duration {
    var seconds: Double {
        let (seconds, attoseconds) = components
        return Double(seconds) + Double(attoseconds) / 1e18
    }
}

/// 首页的速度和流量图的数据（docs/design/connections.md 第 7 节）：首页看得见时读内核按秒的流水账，
/// 带着上一次的游标只拿新结束的秒，每次对准内核的下一个整秒刚过的时候读。所有窗口共用一个，只发一份请求。
/// 内核一直在记：首页没在看、App 在后台期间的那些秒回来时一次补上，图是连续的；离开超过内核的时间窗（120 秒）
/// 拿到的是全量，整个替换。同一次运行的图和累计在连接中、重新连接期间保留，换了运行、确认没在运行才清空。
@MainActor
final class TrafficFeed: ObservableObject {
    /// 最近结束的那一秒的速度。刚开始、刚断开过、隔了很久还没读到新的时没有。
    @Published private(set) var speed: TrafficSpeed?
    /// 最近一次读到的累计。
    @Published private(set) var totals: TrafficTotals?
    /// 最近 `buffer` 秒的点，旧的在前，每秒一个、不间断（没流量的秒是 0）。
    @Published private(set) var points: [TrafficPoint] = []
    /// 已经知道的最后一个时间（内核的秒，最后一个点的 `time`）：图的右边缘不超过它。
    @Published private(set) var latest = 0.0
    /// 内核的时钟换算到 App 的时钟。扩展不给取数时刻（旧版本）、还没读到时没有：图不滚动，每秒走一格。
    @Published private(set) var clock: TrafficClock?
    @Published private(set) var scale = TrafficScale()
    @Published private(set) var error: String?
    /// 图从头来过（换了运行、整个替换）时加一：播放的位置不再接着上一次的往前走。
    @Published private(set) var generation = 0

    /// 图上显示多久。
    static let window = 60.0
    /// 手上留多久：比显示的多，图压着时间画时左边还有前面的点。
    static let buffer: UInt64 = 120
    /// 图比内核晚多久画（像视频的缓冲）：新的一秒结束后约 0.1 秒才读到，晚一秒多一点画，
    /// 线才能一直连到右边缘、平滑地往左走，不用每秒跳一格。
    static let delay = 1.2
    /// 对准内核整秒之后多久去读：内核在整秒时把那一秒定稿，稍等一下免得刚好早了一点、白读一次。
    private static let afterBoundary = 0.05
    /// 隔了这么久才又读（从后台回来、页面刚出现、读失败过）：手上的速度不是现在的，读到新的之前不显示。
    private static let stale: Duration = .seconds(3)

    private let vpn: TunnelController
    private lazy var poller = Poller(every: .seconds(1), next: { [weak self] in await self?.poll() })
    /// 读数属于哪一次运行：换了就清空重来。游标、时钟也属于它。
    private var run: UUID?
    /// 手上的读数属于哪一次连接（`TunnelController.connectionEpoch`）。首页不在看时不读，
    /// 重连后回到首页的第一帧只能显示和现在这次连接对得上的。
    private(set) var epoch: Int?
    /// 下一次从哪一秒接着读（上一次的 `to`）。
    private var cursor: UInt64?
    /// 上一次开始读的时间（App 这边的时钟）。
    private var polled: ContinuousClock.Instant?
    /// 纵轴连续几次（每个新的一秒算一次）都远低于上限：到了就缩回。
    private var lowSeconds = 0
    /// 扩展的协议版本和 App 不同时是哪一次连接、第几次回到前台：同一次里不再读。重连或者回到前台再试一次：
    /// App 挂起期间在系统设置里重启了 VPN（换成了新版本的扩展）时，回来只看到还是连着的，连接的编号不变。
    private var incompatible: (epoch: Int, foregrounds: Int)?
    private var connected: AnyCancellable?

    init(vpn: TunnelController) {
        self.vpn = vpn
        // 隧道一连上就读（首页在看的话），不等这一轮的间隔
        connected = vpn.$status
            .removeDuplicates()
            .filter { $0 == .connected }
            .sink { [weak self] _ in
                Task { @MainActor in self?.poke() }
            }
    }

    func watch() async {
        await poller.watch()
    }

    /// 有事（回到前台）：首页在看的话马上读，不等这一轮的间隔。
    func poke() {
        poller.poke()
    }

    /// 读一次，返回下一次读的时刻（nil 是默认的一秒之后）。
    private func poll() async -> ContinuousClock.Instant? {
        guard vpn.isForeground else { return nil }
        if vpn.confirmedOffline {
            reset(run: nil, epoch: nil)
            return nil
        }
        // 重新连接、断开中：保留同一次运行的，速度不再是现在的。连上时 `connected` 会叫醒
        guard vpn.status == .connected else {
            if speed != nil { speed = nil }
            return nil
        }
        let now = ContinuousClock.now
        if let polled, now - polled > Self.stale, speed != nil { speed = nil }
        polled = now
        let epoch = vpn.connectionEpoch
        // 换了一次连接（中间离线过）：上一次的读数马上不算了，不等这次读到（读失败时也不能把旧的当成这次的显示）
        if epoch != self.epoch { reset(run: nil, epoch: epoch) }
        let foregrounds = vpn.foregrounds
        if let incompatible, incompatible == (epoch, foregrounds) { return nil }
        let result: TunnelResult
        do {
            // 游标属于 `run`：扩展发现运行换了会给全量。只读内存，超时短：等太久时手上的速度早就不是现在的了
            result = try await vpn.request(.traffic(since: cursor), run: run, timeout: 3)
        } catch {
            guard current(epoch, foregrounds) else { return nil }
            let failure = error as? TunnelFailure ?? TunnelFailure(.transport, error.localizedDescription)
            if failure.kind == .unsupported { incompatible = (epoch, foregrounds) }
            // 保留图和游标，下一次读到时把缺的秒补上
            self.error = failure.message
            speed = nil
            return nil
        }
        let received = ContinuousClock.now
        // 等回复期间轮询停了、进了后台、断开重连了：这次读数作废（游标没动，下一次照样补上）
        guard current(epoch, foregrounds), case .traffic(let info, let page) = result else { return nil }
        error = nil
        if info.id != run { reset(run: info.id, epoch: epoch) }
        apply(page, sent: now, received: received)
        return nextPoll(after: page.to, at: received)
    }

    /// 发出请求时的条件还成立：轮询没停、还是同一次连接、中间没进过后台。
    private func current(_ epoch: Int, _ foregrounds: Int) -> Bool {
        !Task.isCancelled && vpn.isForeground && vpn.foregrounds == foregrounds
            && vpn.status == .connected && vpn.connectionEpoch == epoch
    }

    /// 下一个还没拿到的秒（`to`）结束、刚过一点的时刻。按拿到的 `to` 算，不按收到的时间：回复跨过了整秒时，
    /// 那一秒已经结束，马上补读，不白等一整秒。不知道内核的时钟时按默认的一秒。
    private func nextPoll(after to: UInt64, at instant: ContinuousClock.Instant) -> ContinuousClock.Instant? {
        guard let clock else { return nil }
        let wait = Double(to + 1) + Self.afterBoundary - clock.kernelTime(at: instant)
        return instant + .milliseconds(Int(min(max(wait, 0.02), 1.1) * 1000))
    }

    private func apply(_ page: TrafficPage, sent: ContinuousClock.Instant, received: ContinuousClock.Instant) {
        // 迟到的旧读数（同一次运行里时间往回走了）丢掉
        if let cursor, page.to < cursor { return }
        calibrate(page.sampledMs, sent: sent, received: received)
        let oldest = page.to >= Self.buffer ? page.to - Self.buffer : 0
        // `from` 接得上游标是增量；接不上（第一次、离开太久）是全量，替换掉手上的，从头播
        let replaced = page.from != cursor
        // 手上还没有点（新的运行刚开始，前一次读到的是空的）：第一批点也直接定量程，第一个峰值不会被切掉
        let fresh = replaced || self.points.isEmpty
        var points = replaced ? [] : self.points
        if replaced { generation += 1 }
        var bytes: [UInt64: TrafficBucket] = [:]
        for bucket in page.buckets {
            bytes[bucket.second] = bucket
        }
        // 范围里没列出来的秒是 0：每秒补一个点，图是连续的
        for second in max(page.from, oldest)..<max(page.to, page.from) {
            let bucket = bytes[second]
            points.append(TrafficPoint(
                id: second, upload: Double(bucket?.upload ?? 0), download: Double(bucket?.download ?? 0)
            ))
        }
        points.removeAll { $0.id < oldest }
        let added = page.to != cursor
        self.points = points
        cursor = page.to
        latest = Double(page.to)
        totals = TrafficTotals(upload: page.upload, download: page.download, connections: page.connections)
        // 速度是刚结束的那一秒。这次没有新结束的秒（同一秒里又读了）时，手上的还是上一秒的，照旧
        if let last = points.last, last.id + 1 == page.to {
            speed = TrafficSpeed(upload: last.upload, download: last.download)
        }
        if fresh {
            // 新的窗口直接按它自己的量程，不接着上一个窗口的快升慢降
            scale = TrafficScale(at: wantedScale())
            lowSeconds = 0
        } else if added {
            rescale(at: received)
        }
    }

    /// 用这次读数定内核时钟的锚：请求发出和收到的中间那一刻，内核是 `sampled` 毫秒。来回越快误差越小，
    /// 优先留快的：慢的回复照样用它的数据，但不拿来改锚，除非手上的锚旧了（10 秒）。
    private func calibrate(_ sampled: UInt64?, sent: ContinuousClock.Instant, received: ContinuousClock.Instant) {
        guard let sampled else {
            clock = nil
            return
        }
        let rtt = received - sent
        let anchor = TrafficClock(kernel: Double(sampled) / 1000, at: sent + rtt / 2, rtt: rtt)
        if let clock, rtt > clock.rtt + .milliseconds(20), received - clock.at < .seconds(10) { return }
        clock = anchor
    }

    /// 显示的一分钟（加上还没滚进来的）里最高的点，留 15%。
    private func wantedScale() -> Double {
        let start = latest - Self.window - Self.delay - 1
        let peak = points.lazy.filter { $0.time >= start }.map { max($0.upload, $0.download) }.max() ?? 0
        return max(peak * 1.15, TrafficScale.floor)
    }

    /// 新的一秒进来后调纵轴：高了马上放大，连续 3 秒都不到一半才缩回。
    private func rescale(at instant: ContinuousClock.Instant) {
        let wanted = wantedScale()
        if wanted > scale.target {
            lowSeconds = 0
            scale.move(to: wanted, at: instant)
        } else if wanted < scale.target / 2 {
            lowSeconds += 1
            if lowSeconds >= 3 {
                lowSeconds = 0
                scale.move(to: wanted, at: instant)
            }
        } else {
            lowSeconds = 0
        }
    }

    /// 换了运行（或者隧道不在运行）：之前的读数都不算了。
    private func reset(run: UUID?, epoch: Int?) {
        if run == self.run, epoch == self.epoch, cursor == nil, points.isEmpty { return }
        self.run = run
        self.epoch = epoch
        cursor = nil
        speed = nil
        totals = nil
        error = nil
        points = []
        latest = 0
        clock = nil
        scale = TrafficScale()
        lowSeconds = 0
        generation += 1
    }
}
