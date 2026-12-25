import Network
import NetworkExtension

/// 读现在的 Wi-Fi 叫什么（docs/design/network-change.md 第 3 节），由调用方转给内核（scepter_set_ssid）。
/// 只在配置里有 `ssid` 规则时才建。
///
/// 系统没有"名字变了"的通知，所以每次网络路径更新都重读一次，不轮询。
/// 要 `com.apple.developer.networking.wifi-info`；正在用的 VPN 是这个 App 的，不用定位权限。
final class WiFiName {
    /// 刚连上时系统可能还给不出名字：读不到时隔 `retryDelay` 再试，`patience` 以内都读不到就报告 nil。
    private static let retryDelay: TimeInterval = 1
    private static let patience: TimeInterval = 3

    private let queue: DispatchQueue
    private let updated: (String?) -> Void
    /// 第几次路径更新。读是异步的：回来时已经不是这一次的，丢掉。
    private var generation = 0
    /// 在等名字时，到点报告 nil 的计时。路径更新不重新计时：通知来得再勤，也不会一直推迟。
    private var deadline: DispatchWorkItem?

    /// `updated` 在 `queue` 上调用。
    init(queue: DispatchQueue, updated: @escaping (String?) -> Void) {
        self.queue = queue
        self.updated = updated
    }

    /// 默认网卡现在是 `interface`。在 `queue` 上调用，要在告诉内核路径更新之后。
    func pathUpdated(_ interface: NWInterface?) {
        generation += 1
        guard let interface, interface.type == .wifi else {
            stopWaiting()
            // 没有网：名字不动。断一下又回到原来的 Wi-Fi 时，规则的结果不变
            if interface != nil { updated(nil) }
            return
        }
        if deadline == nil {
            let item = DispatchWorkItem { [weak self] in
                guard let self else { return }
                // 不再重试，但还在读的那次晚一点回来仍然算数
                self.deadline = nil
                self.updated(nil)
            }
            deadline = item
            queue.asyncAfter(deadline: .now() + Self.patience, execute: item)
        }
        read(generation)
    }

    private func read(_ generation: Int) {
        NEHotspotNetwork.fetchCurrent { [weak self] network in
            let name = network?.ssid
            self?.queue.async {
                guard let self, self.generation == generation else { return }
                // C 字符串放不下带 NUL 的名字：截断会变成另一个名字，当作读不到
                if let name, !name.isEmpty, !name.utf8.contains(0) {
                    self.stopWaiting()
                    self.updated(name)
                    return
                }
                guard self.deadline != nil else { return }
                self.queue.asyncAfter(deadline: .now() + Self.retryDelay) { [weak self] in
                    guard let self, self.generation == generation, self.deadline != nil else { return }
                    self.read(generation)
                }
            }
        }
    }

    private func stopWaiting() {
        deadline?.cancel()
        deadline = nil
    }
}
