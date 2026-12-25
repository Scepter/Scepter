import NetworkExtension

/// 首页状态卡片显示的阶段，和按下按钮做什么。只从 `TunnelController` 的状态算，界面不自己判断。
enum TunnelPhase: Equatable {
    /// 还没读到系统里的 VPN 状态（App 刚打开）：VPN 可能开着，不能先说没连。
    case unknown
    case offline(canStart: Bool)
    /// `cancellable`：系统受理之后才能取消，之前是 App 自己的准备（很短；第一次会弹系统的授权框）。
    case starting(cancellable: Bool)
    /// 启动要等的规则集还没下载完，还差几份。
    case loading(missing: Int)
    case connected(since: Date?)
    case reconnecting
    case stopping

    enum Command { case start, stop }

    /// 现在按下去做什么；nil：不能按。
    var command: Command? {
        switch self {
        case .offline(canStart: true): .start
        case .starting(cancellable: true), .loading, .connected, .reconnecting: .stop
        case .unknown, .offline, .starting, .stopping: nil
        }
    }

    /// 在变化中，转圈。
    var isTransient: Bool {
        switch self {
        case .starting, .loading, .reconnecting, .stopping: true
        case .unknown, .offline, .connected: false
        }
    }

    @MainActor
    init(_ vpn: TunnelController) {
        self = switch vpn.status {
        case .connecting: vpn.missingRuleSets > 0 ? .loading(missing: vpn.missingRuleSets) : .starting(cancellable: true)
        case .connected: .connected(since: vpn.connectedSince)
        case .reasserting: .reconnecting
        case .disconnecting: .stopping
        // 从按下到系统受理，和失败后还在读原因的那一会儿，都算启动中：不闪回「未连接」
        case _ where vpn.starting || vpn.busy: .starting(cancellable: false)
        // 读系统的 VPN 配置失败时也让启动，启动会重新保存一次
        case _ where !vpn.loaded && vpn.profileError == nil: .unknown
        default: .offline(canStart: vpn.config != nil)
        }
    }
}
