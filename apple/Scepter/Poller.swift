import Foundation

/// 页面看得见时定时拉数据（docs/design/app-ipc.md 第 6 节第 3 条）：所有窗口里有一个页面在看才拉，
/// 同一时刻最多一轮在途，一轮做完再等下一次。前后台、隧道状态由 `tick` 自己看。
@MainActor
final class Poller {
    private let interval: Duration
    /// 拉一轮，返回下一轮的时刻（nil 是做完之后再等 `interval`）。
    private let tick: @MainActor () async -> ContinuousClock.Instant?
    private var viewers = 0
    /// 现在的循环。最后一个页面走了就停，再有页面出现时另起一个。
    private var loop: Task<Void, Never>?
    /// 停掉的上一个循环：它在途的那一轮可能还没回来，新的循环等它收尾再拉，同一时刻最多一轮在途。
    private var draining: Task<Void, Never>?
    /// 现在的循环两轮之间等待的那一段：`poke` 取消它，马上拉下一轮。
    private var waiting: Task<Void, Never>?
    /// 现在的循环拉的过程中被 `poke` 过：这一轮做完不等，马上再拉（这一轮可能是在条件满足之前开始的）。
    private var poked = false

    init(every interval: Duration, _ tick: @escaping @MainActor () async -> Void) {
        self.interval = interval
        self.tick = { await tick(); return nil }
    }

    /// 每一轮自己定下一轮的时刻（比如对准内核的整秒），没说的按 `interval`。用时刻不用时长：
    /// 算好之后主线程忙了一会儿，也不会把下一轮跟着往后推。
    init(every interval: Duration, next tick: @escaping @MainActor () async -> ContinuousClock.Instant?) {
        self.interval = interval
        self.tick = tick
    }

    /// 页面的 `.task` 里调：页面出现时开始拉（马上拉一次），页面消失（任务取消）时返回，最后一个页面走了就停。
    func watch() async {
        viewers += 1
        if loop == nil { start() }
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(3600))
        }
        viewers -= 1
        if viewers == 0 { stop() }
    }

    /// 有事（回到前台、隧道连上了）：在等下一轮的话马上拉；正在拉的这一轮不打断，做完马上再拉一轮。
    /// 没人在看时什么都不做。
    func poke() {
        guard loop != nil else { return }
        if let waiting { waiting.cancel() } else { poked = true }
    }

    private func start() {
        let previous = draining
        loop = Task { [weak self] in
            await previous?.value
            while !Task.isCancelled {
                guard let self else { return }
                self.poked = false
                let next = await self.tick() ?? ContinuousClock.now + self.interval
                // 停了：`waiting`、`poked` 已经归下一个循环，不再碰
                guard !Task.isCancelled else { return }
                if self.poked { continue }
                let waiting = Task<Void, Never> { _ = try? await Task.sleep(until: next, clock: .continuous) }
                self.waiting = waiting
                await waiting.value
                guard !Task.isCancelled else { return }
                self.waiting = nil
            }
        }
    }

    private func stop() {
        loop?.cancel()
        waiting?.cancel()
        draining = loop
        loop = nil
        waiting = nil
        poked = false
    }
}
