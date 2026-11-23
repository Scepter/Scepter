import SwiftUI
import UniformTypeIdentifiers

struct TunnelView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var vpn = TunnelController()
    @State private var config: ConfigurationFile?
    @State private var configError: String?
    @State private var importing = false

    var body: some View {
        Form {
            Section("配置") {
                Button("导入配置文件") { importing = true }
                if let config {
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
                if let configError { Text(configError).foregroundStyle(.red) }
            }

            Section("VPN") {
                LabeledContent("状态", value: vpn.status.displayName)
                Button("启动") { Task { await vpn.start() } }
                    .disabled(config == nil || vpn.busy || !(vpn.status == .invalid || vpn.status == .disconnected))
                Button("停止") { vpn.stop() }
                    .disabled(vpn.busy || ![.connecting, .connected, .reasserting].contains(vpn.status))
                if let error = vpn.actionError { LabeledContent("操作失败", value: error) }
                if let error = vpn.disconnectError { LabeledContent("最近断开原因", value: error) }
            }
        }
        .navigationTitle("Spectra")
        .fileImporter(isPresented: $importing, allowedContentTypes: [.yaml, .plainText]) { result in
            do {
                try ConfigurationFile.importFile(result.get())
                loadConfig()
            } catch let error as CocoaError where error.code == .userCancelled {
                return
            } catch {
                configError = error.localizedDescription
            }
        }
        .task {
            loadConfig()
            await vpn.reload()
        }
        .onChange(of: scenePhase) { _, phase in
            guard phase == .active else { return }
            loadConfig()
            Task { await vpn.reload() }
        }
    }

    private func loadConfig() {
        do {
            config = try ConfigurationFile.current()
            configError = nil
        } catch {
            config = nil
            configError = error.localizedDescription
        }
    }
}
