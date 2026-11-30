import SwiftUI

@main
struct SpectraApp: App {
    /// 所有窗口（iPad 多窗口）共用一个：离线预选的写入队列和启动前的等待要是同一个，
    /// 否则在一个窗口点选、另一个窗口启动时，启动不会等那次保存。
    @StateObject private var vpn = TunnelController()

    var body: some Scene {
        WindowGroup {
            TabView {
                NavigationStack { TunnelView(vpn: vpn) }
                    .tabItem { Label("隧道", systemImage: "network") }
                NavigationStack { LogView() }
                    .tabItem { Label("日志", systemImage: "text.alignleft") }
            }
        }
    }
}
