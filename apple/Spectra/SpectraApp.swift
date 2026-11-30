import SwiftUI

@main
struct SpectraApp: App {
    @Environment(\.scenePhase) private var scenePhase
    /// 所有窗口（iPad 多窗口）共用一个：离线预选的写入队列和启动前的等待要是同一个，
    /// 否则在一个窗口点选、另一个窗口启动时，启动不会等那次保存。
    @StateObject private var vpn = TunnelController()

    var body: some Scene {
        WindowGroup {
            TabView {
                NavigationStack { TunnelView(vpn: vpn) }
                    .tabItem { Label("隧道", systemImage: "network") }
                PolicyPage(vpn: vpn)
                    .tabItem { Label("策略", systemImage: "arrow.triangle.branch") }
                NavigationStack { LogView() }
                    .tabItem { Label("日志", systemImage: "text.alignleft") }
            }
            // 隧道页、策略页都用：打开窗口时读配置、VPN 状态和分组
            .task {
                vpn.loadConfig()
                await vpn.reload()
            }
        }
        // App 回到前台时重读（所有窗口合起来的状态，多窗口也只读一次）
        .onChange(of: scenePhase) { _, phase in
            guard phase == .active else { return }
            vpn.loadConfig()
            Task { await vpn.reload() }
        }
    }
}
