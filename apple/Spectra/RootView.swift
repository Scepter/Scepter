import SwiftUI

/// 一个窗口的界面：系统标签栏上三个页面，加一个单独的开始按钮。
struct RootView: View {
    @ObservedObject var vpn: TunnelController
    let traffic: TrafficFeed
    let connections: ConnectionFeed
    let logs: LogFeed
    /// 这个窗口里按开始没启动的原因。
    @State private var failure: String?

    var body: some View {
        TunnelTabBar(
            pages: [
                .init(title: "首页", symbol: "house",
                      content: AnyView(HomePage(vpn: vpn, traffic: traffic, connections: connections))),
                .init(title: "策略", symbol: "arrow.triangle.branch", content: AnyView(PolicyPage(vpn: vpn))),
                .init(title: "设置", symbol: "gearshape", content: AnyView(SettingsPage(vpn: vpn, logs: logs))),
            ],
            toggle: TunnelToggle(vpn),
            onToggle: run
        )
        .ignoresSafeArea()
        .alert("没有启动", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("好", role: .cancel) {}
        } message: {
            Text(failure ?? "")
        }
    }

    /// 按的是看到的那个动作：状态在按下前变了（比如刚连上），不把「开始」当成「停止」执行。
    private func run(_ shown: TunnelToggle) {
        guard let command = shown.command, TunnelToggle(vpn).command == command else { return }
        switch command {
        case .start:
            Task {
                if case .failed(let message) = await vpn.start() { failure = message }
            }
        case .stop:
            vpn.stop()
        }
    }
}
