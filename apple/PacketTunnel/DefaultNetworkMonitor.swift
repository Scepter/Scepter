import Network

/// 默认网络换了时通知一次（docs/design/platform.md「宿主接口」），由调用方转给内核（spectra_network_changed）。
///
/// 和桌面上内核自己的监控一样，只看默认网卡：`NWPath.availableInterfaces` 按系统的偏好排序，
/// 取第一个物理网卡（Wi-Fi、蜂窝、有线），按它的 index 判断换没换。第一次读到只记下来不通知；
/// 没网了、又有网了各通知一次（`en0 → 没网 → en0` 也会让旧连接结束）。
/// 同一个网卡上换了 Wi-Fi 而中间没有断网时，单看网卡认不出来，不通知。
final class DefaultNetworkMonitor {
    private enum Observed: Equatable {
        case none
        case interface(Int)
    }

    private let monitor = NWPathMonitor()
    /// nil：还没收到第一次。
    private var last: Observed?

    /// `changed` 在 `queue` 上调用。
    init(queue: DispatchQueue, changed: @escaping () -> Void) {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let now = Self.observe(path)
            defer { self.last = now }
            guard let last = self.last, last != now else { return }
            changed()
        }
        monitor.start(queue: queue)
    }

    func cancel() {
        monitor.cancel()
    }

    private static func observe(_ path: NWPath) -> Observed {
        guard path.status == .satisfied,
              let interface = path.availableInterfaces.first(where: {
                  [.wifi, .cellular, .wiredEthernet].contains($0.type)
              })
        else { return .none }
        return .interface(interface.index)
    }
}
