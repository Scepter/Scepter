import SwiftUI
import UniformTypeIdentifiers

struct TunnelView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var vpn = TunnelController()
    #if BENCH
    @StateObject private var bench = BenchRunner()
    #endif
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

            if !vpn.groups.isEmpty || vpn.groupError != nil {
                Section("分组") {
                    // 用下标当身份：tag 按字节区分，String 的 == 会把规范等价的名字当成同一个（见 Groups.swift）
                    ForEach(vpn.groups.indices, id: \.self) { index in
                        let group = vpn.groups[index]
                        if group.type == "selector" {
                            Picker(group.tag, selection: Binding(
                                get: { group.members.firstIndex { sameTag($0.tag, group.selected) } ?? -1 },
                                set: { member in
                                    Task { await vpn.select(group: group.tag, member: group.members[member].tag) }
                                }
                            )) {
                                ForEach(group.members.indices, id: \.self) { i in
                                    Text(memberLabel(group.members[i])).tag(i)
                                }
                            }
                        } else {
                            LabeledContent("\(group.tag)（\(group.type)）", value: group.selected)
                            ForEach(group.members.indices, id: \.self) { i in
                                Text(memberLabel(group.members[i]))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Button("测速 \(group.tag)") { Task { await vpn.probe(group: group.tag) } }
                            .font(.caption)
                    }
                    Button("刷新") { Task { await vpn.refreshGroups() } }
                    if let error = vpn.groupError { Text(error).foregroundStyle(.red) }
                }
            }

            #if BENCH
            BenchSection(runner: bench, vpn: vpn)
            #endif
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
            #if BENCH
            await bench.autorun(vpn: vpn)
            #endif
        }
        .onChange(of: scenePhase) { _, phase in
            guard phase == .active else { return }
            loadConfig()
            Task { await vpn.reload() }
        }
    }

    private func memberLabel(_ member: MemberState) -> String {
        switch member.state {
        case "up": return "\(member.tag)  \(member.delayMs.map { "\($0) ms" } ?? "")"
        case "down": return "\(member.tag)  ✕ \(member.error ?? "")"
        default: return member.tag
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
