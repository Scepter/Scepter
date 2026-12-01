import Foundation

/// 页面看得见时定时拉数据（docs/design/app-ipc.md 第 6 节第 3 条）：所有窗口里有一个页面在看才拉，
/// 同一时刻最多一轮在途，一轮做完再等下一次。前后台、隧道状态由 `tick` 自己看。
@MainActor
final class Poller {
    private let interval: Duration
    private let tick: @MainActor () async -> Void
    private var viewers = 0
    private var loop: Task<Void, Never>?

    init(every interval: Duration, _ tick: @escaping @MainActor () async -> Void) {
        self.interval = interval
        self.tick = tick
    }

    /// 页面的 `.task` 里调：页面出现时开始拉（马上拉一次），页面消失（任务取消）时返回，最后一个页面走了就停。
    func watch() async {
        viewers += 1
        if loop == nil {
            loop = Task { [interval, tick] in
                while !Task.isCancelled {
                    await tick()
                    try? await Task.sleep(for: interval)
                }
            }
        }
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(3600))
        }
        viewers -= 1
        if viewers == 0 {
            loop?.cancel()
            loop = nil
        }
    }
}
