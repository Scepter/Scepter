import SwiftUI

/// 首页：隧道的状态和开关、出站模式、实时流量（点进去是连接）和工具。只放全局的状态和控制，不偏向哪个分组。
/// 模块下面不放提示：警告统一收进导航栏上的警告按钮（`HomeWarnings`），有的时候才出现。
struct HomePage: View {
    @ObservedObject var vpn: TunnelController
    /// 看着它：流量读失败也是一条警告。
    @ObservedObject var traffic: TrafficFeed
    let connections: ConnectionFeed
    @State private var path = NavigationPath()
    @State private var showingWarnings = false
    /// 在这个窗口里按启动没成功的原因，留在卡片上，下一次启动时清掉。
    @State private var failure: String?

    var body: some View {
        let warnings = HomeWarning.collect(vpn: vpn, traffic: traffic)

        NavigationStack(path: $path) {
            Form {
                Section {
                    TunnelCard(
                        phase: TunnelPhase(vpn), configName: vpn.config?.name, failure: failure, action: run
                    )
                    .listRowSeparator(.hidden)

                    if let policy = vpn.displayedPolicy, let mode = policy.mode {
                        // 启动、校准时点击由 TunnelController 决定受不受理（校准中排队），样子不变
                        OutboundModeSelector(selection: mode.mode) { vpn.setMode($0, origin: policy.origin) }
                            .padding(.bottom, 6)
                            .listRowSeparator(.hidden)
                    }
                }

                if vpn.config == nil {
                    Section {
                        NavigationLink(value: HomeDestination.configuration) {
                            Label("导入配置文件", systemImage: "doc.badge.plus")
                        }
                    }
                }

                HomeTrafficSection(vpn: vpn, traffic: traffic)

                HomeToolsSection { path.append(HomeDestination.tool($0)) }
            }
            .refreshable { await vpn.refresh() }
            .navigationTitle("首页")
            .toolbar {
                if !warnings.isEmpty {
                    ToolbarItem(placement: .topBarTrailing) {
                        HomeWarningButton(count: warnings.count) { showingWarnings = true }
                    }
                }
            }
            .sheet(isPresented: $showingWarnings) {
                HomeWarningsSheet(warnings: warnings)
            }
            // 首页看得见时读流量（没连着时 TrafficFeed 自己不读）
            .task { await traffic.watch() }
            .navigationDestination(for: HomeDestination.self) { destination in
                switch destination {
                case .connections: ConnectionsView(vpn: vpn, feed: connections)
                case .configuration: ConfigurationPage(vpn: vpn)
                case .tool(let tool): DevelopingPage(title: tool.title, symbol: tool.symbol)
                }
            }
        }
        // 别处启动的也算：开始连接了，上一次的失败就过去了
        .onChange(of: vpn.connectionEpoch) { failure = nil }
    }

    /// 按的是看到的那个动作：状态在按下前变了（比如刚连上），不把「启动」当成「停止」执行。
    private func run(_ command: TunnelPhase.Command) {
        guard TunnelPhase(vpn).command == command else { return }
        switch command {
        case .start:
            failure = nil
            Task {
                if case .failed(let message) = await vpn.start() { failure = message }
            }
        case .stop:
            vpn.stop()
        }
    }
}

enum HomeDestination: Hashable {
    case connections, configuration
    case tool(HomeTool)
}
