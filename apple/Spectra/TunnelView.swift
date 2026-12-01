import SwiftUI
import UniformTypeIdentifiers

struct TunnelView: View {
    @ObservedObject var vpn: TunnelController
    @ObservedObject var traffic: TrafficFeed
    #if BENCH
    @StateObject private var bench = BenchRunner()
    #endif
    @State private var importing = false

    var body: some View {
        Form {
            Section("配置") {
                Button("导入配置文件") { importing = true }
                // 配置可能被别处换了（比如 devicectl 推送）：重读配置和分组
                Button("重新读取") { vpn.reloadConfig() }
                if let config = vpn.config {
                    LabeledContent("文件", value: config.name)
                    LabeledContent("大小", value: "\(config.size) 字节")
                    if let modified = config.modified {
                        LabeledContent("修改时间", value: modified.formatted(date: .abbreviated, time: .standard))
                    }
                    NavigationLink("预览配置") {
                        ScrollView([.horizontal, .vertical]) {
                            Text(verbatim: config.text)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .padding()
                        }
                        .navigationTitle(config.name)
                        .navigationBarTitleDisplayMode(.inline)
                    }
                } else {
                    Text("尚未导入配置").foregroundStyle(.secondary)
                }
                if let error = vpn.configError { Text(error).foregroundStyle(.red) }
            }

            Section("VPN") {
                LabeledContent("状态", value: vpn.status.displayName)
                Button("启动") { Task { await vpn.start() } }
                    .disabled(vpn.config == nil || vpn.busy || !(vpn.status == .invalid || vpn.status == .disconnected))
                Button("停止") { vpn.stop() }
                    .disabled(vpn.busy || ![.connecting, .connected, .reasserting].contains(vpn.status))
                if let error = vpn.actionError { LabeledContent("操作失败", value: error) }
                if let error = vpn.disconnectError { LabeledContent("最近断开原因", value: error) }
            }

            if vpn.status == .connected {
                TrafficSection(traffic: traffic)
            }

            #if BENCH
            BenchSection(runner: bench, vpn: vpn)
            #endif
        }
        .navigationTitle("Spectra")
        // 隧道页看得见时读流量（没连着时 TrafficFeed 自己不读）
        .task { await traffic.watch() }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.yaml, .plainText]) { result in
            // 取消选择时什么都不做
            guard case .success(let url) = result else { return }
            Task { await vpn.importConfig(url) }
        }
        #if BENCH
        // 等 App 读到 VPN 状态（SpectraApp）再跑
        .task(id: vpn.loaded) {
            guard vpn.loaded else { return }
            await bench.autorun(vpn: vpn)
        }
        #endif
    }
}
