import NetworkExtension

/// 标签栏上开始按钮的样子和按下去做什么。只从 `TunnelController` 的状态算，界面不自己判断。
///
/// 样子只跟持续的状态走：开着（连接中到断开完）是绿色的「停止」，否则是「开始」；没有配置时变灰。
/// 启动中、断开中按了不响应，但样子不变，不闪。
struct TunnelToggle: Equatable {
    enum Command { case start, stop }

    let isOn: Bool
    /// 没开着、又没有配置：启动不了，灰掉。
    let isAvailable: Bool
    /// 现在按下去做什么；nil：不响应。
    let command: Command?

    var title: String { isOn ? "停止" : "开始" }

    @MainActor
    init(_ vpn: TunnelController) {
        isOn = !vpn.offline
        isAvailable = isOn || vpn.config != nil
        command = switch vpn.status {
        case _ where vpn.busy: nil
        case .invalid, .disconnected: vpn.config == nil ? nil : .start
        // 连接中按是取消；配置文件不在了也要能停
        case .connecting, .connected, .reasserting: .stop
        default: nil
        }
    }
}
