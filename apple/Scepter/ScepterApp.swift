import SwiftUI

@main
struct ScepterApp: App {
    @Environment(\.scenePhase) private var scenePhase
    /// 所有窗口（iPad 多窗口）共用一个：离线预选的写入队列和启动前的等待要是同一个，
    /// 否则在一个窗口点选、另一个窗口启动时，启动不会等那次保存。
    @StateObject private var vpn: TunnelController
    /// 连接页、日志页的数据，所有窗口共用：同一份数据只有一个在拉（docs/design/app-ipc.md 第 6 节）。
    @StateObject private var connections: ConnectionFeed
    @StateObject private var logs: LogFeed
    @StateObject private var traffic: TrafficFeed

    init() {
        let vpn = TunnelController()
        _vpn = StateObject(wrappedValue: vpn)
        _connections = StateObject(wrappedValue: ConnectionFeed(vpn: vpn))
        _logs = StateObject(wrappedValue: LogFeed(vpn: vpn))
        _traffic = StateObject(wrappedValue: TrafficFeed(vpn: vpn))
    }

    var body: some Scene {
        WindowGroup {
            RootView(vpn: vpn, traffic: traffic, connections: connections, logs: logs)
            // 打开窗口时读配置、VPN 状态和分组
            .task { await vpn.resume() }
            #if BENCH
            // 等 App 读到 VPN 状态再跑；多个窗口也只跑一次（BenchRunner.autorun）
            .task(id: vpn.loaded) {
                guard vpn.loaded else { return }
                await BenchRunner.shared.autorun(vpn: vpn)
            }
            #endif
        }
        // 所有窗口合起来的状态，多窗口也只做一次（docs/design/app-ipc.md 5.3）：
        // 回到前台校准连接状态、刷新；进入后台不再自动重试
        // 前后台只在这里同步地记，别处（窗口的 .task、异步的 resume）只读
        .onChange(of: scenePhase, initial: true) { _, phase in
            switch phase {
            case .active:
                vpn.enterForeground()
                // 首页在看的话马上读流量：轮询的这一拍可能刚好在回到前台之前，不等它再睡满一轮
                traffic.poke()
                Task { await vpn.resume() }
            case .background:
                vpn.enterBackground()
            default:
                break
            }
        }
    }
}
