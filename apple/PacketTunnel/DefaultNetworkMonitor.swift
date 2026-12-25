import Network

/// 网络路径每更新一次就报告现在的默认网卡（docs/design/network-change.md），由调用方转给内核（scepter_path_updated）。
/// 换没换网由内核判断，这里不去重：同一个网卡上换了 Wi-Fi 时网卡没变，变的是地址。
///
/// `NWPath.availableInterfaces` 按系统的偏好排序，取第一个物理网卡（Wi-Fi、蜂窝、有线）。
final class DefaultNetworkMonitor {
    private let monitor = NWPathMonitor()
    private let updated: (NWInterface?) -> Void

    /// `updated` 在 `queue` 上调用，参数是默认网卡，nil 是没有网。
    init(queue: DispatchQueue, updated: @escaping (NWInterface?) -> Void) {
        self.updated = updated
        monitor.pathUpdateHandler = { path in
            updated(Self.defaultInterface(path))
        }
        monitor.start(queue: queue)
    }

    /// 不等系统通知，再报告一次。在 `queue` 上调用。
    func refresh() {
        updated(Self.defaultInterface(monitor.currentPath))
    }

    func cancel() {
        monitor.cancel()
    }

    private static func defaultInterface(_ path: NWPath) -> NWInterface? {
        guard path.status == .satisfied else { return nil }
        return path.availableInterfaces.first {
            [.wifi, .cellular, .wiredEthernet].contains($0.type)
        }
    }
}
