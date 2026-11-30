import SwiftUI
import UniformTypeIdentifiers

struct TunnelView: View {
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject var vpn: TunnelController
    #if BENCH
    @StateObject private var bench = BenchRunner()
    #endif
    @State private var importing = false

    var body: some View {
        Form {
            Section("配置") {
                Button("导入配置文件") { importing = true }
                // 配置可能被别处换了（比如 devicectl 推送）：重读配置和分组
                Button("重新读取") { vpn.loadConfig() }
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

            if !vpn.groups.isEmpty || vpn.groupError != nil {
                Section {
                    // 用下标当身份：tag 按字节区分，String 的 == 会把规范等价的名字当成同一个（见 Groups.swift）
                    ForEach(vpn.groups.indices, id: \.self) { index in
                        let group = vpn.groups[index]
                        let version = vpn.groupsVersion
                        if group.type == "selector" {
                            Picker(group.tag, selection: Binding(
                                get: { group.members.firstIndex { sameTag($0.tag, group.selected) } ?? -1 },
                                set: { member in
                                    vpn.select(group: group.tag, member: group.members[member].tag, version: version)
                                }
                            )) {
                                ForEach(group.members.indices, id: \.self) { i in
                                    Text(memberLabel(group.members[i])).tag(i)
                                }
                            }
                            .disabled(!vpn.canSelect)
                        } else {
                            LabeledContent("\(group.tag)（\(group.type)）", value: group.selected)
                            ForEach(group.members.indices, id: \.self) { i in
                                Text(memberLabel(group.members[i]))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        // 测速只在运行时有：App 自己不拨号（docs/design/groups.md 7.1）
                        if vpn.groupSource == .live && vpn.status == .connected && vpn.liveLoaded {
                            Button("测速 \(group.tag)") { Task { await vpn.probe(group: group.tag) } }
                                .font(.caption)
                        }
                    }
                    Button("刷新") { Task { await vpn.refresh() } }
                    if let error = vpn.groupError { Text(error).foregroundStyle(.red) }
                } header: {
                    Text(groupHeader)
                } footer: {
                    if vpn.importedWhileRunning { Text("新配置下次启动时使用") }
                }
            }

            #if BENCH
            BenchSection(runner: bench, vpn: vpn)
            #endif
        }
        .navigationTitle("Spectra")
        .fileImporter(isPresented: $importing, allowedContentTypes: [.yaml, .plainText]) { result in
            // 取消选择时什么都不做
            guard case .success(let url) = result else { return }
            Task { await vpn.importConfig(url) }
        }
        .task {
            vpn.loadConfig()
            await vpn.reload()
            #if BENCH
            await bench.autorun(vpn: vpn)
            #endif
        }
        .onChange(of: scenePhase) { _, phase in
            guard phase == .active else { return }
            vpn.loadConfig()
            Task { await vpn.reload() }
        }
    }

    /// 分组区的标题：说明显示的是什么时候的状态。
    private var groupHeader: String {
        switch vpn.groupSource {
        case .preview:
            switch vpn.status {
            case .invalid, .disconnected: return "分组（启动时）"
            default: return "分组（启动时，\(vpn.status.displayName)）"
            }
        case .live:
            if vpn.status == .connected && vpn.liveLoaded { return "分组" }
            return "分组（\(vpn.status.displayName)）"
        }
    }

    private func memberLabel(_ member: MemberState) -> String {
        switch member.state {
        case "up": return "\(member.tag)  \(member.delayMs.map { "\($0) ms" } ?? "")"
        case "down": return "\(member.tag)  ✕ \(member.error ?? "")"
        default: return member.tag
        }
    }
}
