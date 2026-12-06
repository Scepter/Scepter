import SwiftUI

/// 设置页：配置文件、规则集、日志。
struct SettingsPage: View {
    @ObservedObject var vpn: TunnelController
    let logs: LogFeed

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    NavigationLink {
                        ConfigurationPage(vpn: vpn)
                    } label: {
                        LabeledContent {
                            Text(vpn.config?.name ?? "未导入")
                        } label: {
                            Label("配置文件", systemImage: "doc.text")
                        }
                    }

                    NavigationLink {
                        ResourcesPage(vpn: vpn, store: vpn.resources)
                    } label: {
                        Label("规则集", systemImage: "list.bullet.rectangle")
                    }

                    NavigationLink {
                        LogView(vpn: vpn, feed: logs)
                    } label: {
                        Label("日志", systemImage: "text.alignleft")
                    }
                }

                #if BENCH
                BenchSection(runner: .shared, vpn: vpn)
                #endif
            }
            .navigationTitle("设置")
        }
    }
}
