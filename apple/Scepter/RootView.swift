import SwiftUI

/// 一个窗口的界面：系统标签栏上三个页面。启动、停止在首页的状态卡片上（`TunnelCard`）。
struct RootView: View {
    let vpn: TunnelController
    let traffic: TrafficFeed
    let connections: ConnectionFeed
    let logs: LogFeed

    var body: some View {
        TabView {
            Tab("首页", systemImage: "house") {
                HomePage(vpn: vpn, traffic: traffic, connections: connections)
            }
            Tab("策略", systemImage: "arrow.triangle.branch") {
                PolicyPage(vpn: vpn)
            }
            Tab("设置", systemImage: "gearshape") {
                SettingsPage(vpn: vpn, logs: logs)
            }
        }
    }
}
