import Network

/// 网络路径每更新一次就报告现在的默认网卡（docs/design/network-change.md），由调用方转给内核（scepter_path_updated）。
/// 换没换网由内核判断，这里不去重：同一个网卡上换了 Wi-Fi 时网卡没变，变的是地址。
///
/// `NWPath.availableInterfaces` 按系统的偏好排序，取第一个物理网卡（Wi-Fi、蜂窝、有线）。
final class DefaultNetworkMonitor {
    private let monitor = NWPathMonitor()

    /// `updated` 在 `queue` 上调用，参数是默认网卡的 index，0 是没有网。
    init(queue: DispatchQueue, updated: @escaping (UInt32) -> Void) {
        monitor.pathUpdateHandler = { path in
            updated(Self.defaultInterface(path))
        }
        monitor.start(queue: queue)
    }

    func cancel() {
        monitor.cancel()
    }

    private static func defaultInterface(_ path: NWPath) -> UInt32 {
        guard path.status == .satisfied,
              let interface = path.availableInterfaces.first(where: {
                  [.wifi, .cellular, .wiredEthernet].contains($0.type)
              })
        else { return 0 }
        return UInt32(interface.index)
    }
}
