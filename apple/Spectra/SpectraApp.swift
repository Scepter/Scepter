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
            .task { await vpn.resume() }
        }
        // 所有窗口合起来的状态，多窗口也只做一次（docs/design/app-ipc.md 5.3）：
        // 回到前台校准连接状态、刷新；进入后台不再自动重试
        // 前后台只在这里同步地记，别处（窗口的 .task、异步的 resume）只读
        .onChange(of: scenePhase, initial: true) { _, phase in
            switch phase {
            case .active:
                vpn.enterForeground()
                Task { await vpn.resume() }
            case .background:
                vpn.enterBackground()
            default:
                break
            }
        }
    }
}
