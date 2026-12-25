import SwiftUI
import UniformTypeIdentifiers

/// 配置文件：现在用的是哪个、导入新的、重新读取、看内容。只有一份配置（App Group 里的 config.yaml）。
struct ConfigurationPage: View {
    @ObservedObject var vpn: TunnelController
    @State private var importing = false

    var body: some View {
        Form {
            Section {
                if let config = vpn.config {
                    LabeledContent("文件", value: config.name)
                    LabeledContent("大小", value: bytes(UInt64(config.size)))
                    if let modified = config.modified {
                        LabeledContent("修改时间", value: modified.formatted(date: .abbreviated, time: .standard))
                    }
                    NavigationLink("查看内容") {
                        ConfigurationContentPage(config: config)
                    }
                } else {
                    Text("尚未导入配置").foregroundStyle(.secondary)
                }
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    if vpn.importedWhileRunning { Text("隧道还在用原来的配置") }
                    if let error = vpn.applyError { Text(error).foregroundStyle(.red) }
                    if let error = vpn.configError { Text(error).foregroundStyle(.red) }
                }
            }

            if vpn.importedWhileRunning || vpn.applying {
                Section {
                    Button {
                        vpn.applyConfig()
                    } label: {
                        HStack {
                            Label("立即应用", systemImage: "checkmark.circle")
                            Spacer()
                            if vpn.applying { ProgressView() }
                        }
                    }
                    .disabled(vpn.applying)
                } footer: {
                    Text("不用重新连接，正在传输的 TCP 连接不会断")
                }
            }

            Section {
                Button("导入配置文件", systemImage: "square.and.arrow.down") { importing = true }
                // 配置可能被别处换了（比如 devicectl 推送）：重读配置和分组
                Button("重新读取", systemImage: "arrow.clockwise") { vpn.reloadConfig() }
            }
        }
        .navigationTitle("配置文件")
        .navigationBarTitleDisplayMode(.inline)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.yaml, .plainText]) { result in
            // 取消选择时什么都不做
            guard case .success(let url) = result else { return }
            Task { await vpn.importConfig(url) }
        }
    }
}

private struct ConfigurationContentPage: View {
    let config: ConfigurationFile

    var body: some View {
        ScrollView([.horizontal, .vertical]) {
            Text(verbatim: config.text)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .padding()
        }
        .navigationTitle(config.name)
        .navigationBarTitleDisplayMode(.inline)
    }
}
