import SwiftUI

@main
struct SpectraApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                NavigationStack { TunnelView() }
                    .tabItem { Label("隧道", systemImage: "network") }
                NavigationStack { LogView() }
                    .tabItem { Label("日志", systemImage: "text.alignleft") }
            }
        }
    }
}
