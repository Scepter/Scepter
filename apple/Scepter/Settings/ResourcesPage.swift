import NetworkExtension
import SwiftUI

/// 规则集（远程名单）的管理：状态、全部更新、单份更新（docs/design/rule-set.md 7.5）。不开 VPN 也能用。
/// 显示的是磁盘上的版本；下载的只是候选版本，下次启动隧道时检查后换上。
struct ResourcesPage: View {
    @ObservedObject var vpn: TunnelController
    @ObservedObject var store: ResourceStore

    var body: some View {
        Form {
            if let error = store.loadError {
                Section { Text(error).foregroundStyle(.red) }
            }
            if store.items.isEmpty, store.loadError == nil {
                Section {
                    Text("配置里没有远程规则集（rule-sets 里写 url 的名单）。")
                        .foregroundStyle(.secondary)
                }
            } else {
                Section {
                    ForEach(store.items) { item in
                        NavigationLink {
                            ResourceDetailPage(vpn: vpn, store: store, tag: item.tag)
                        } label: {
                            ResourceRow(
                                item: item, updating: store.updating.contains(item.tag),
                                rejected: store.isRejected(item)
                            )
                        }
                    }
                } footer: {
                    footer
                }
                Section {
                    if store.isUpdating {
                        Button("取消更新", systemImage: "xmark.circle", role: .cancel) { cancel() }
                    } else {
                        Button("全部更新", systemImage: "arrow.down.circle") {
                            Task { await store.update(tags: nil, all: true) }
                        }
                    }
                }
            }
        }
        .navigationTitle("规则集")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await store.reload() }
        .task { await store.reload() }
    }

    /// 启动前的补齐也在这里显示为更新中：经 TunnelController 取消，这次启动就不再继续。
    private func cancel() {
        if vpn.preparingResources { vpn.cancelPreparing() } else { store.cancelUpdate() }
    }

    @ViewBuilder
    private var footer: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let error = store.updateError {
                Text(error).foregroundStyle(.red)
            } else if let report = store.lastReport {
                ReportSummary(report: report)
            }
            if !vpn.offline {
                Text("隧道运行中：下载的新版本下次启动隧道时使用。")
            }
        }
    }
}

/// 列表里的一行：tag、大小、上次更新，出错时红字。
private struct ResourceRow: View {
    let item: ResourceStatus
    let updating: Bool
    /// 上次更新的检查说这份新版本换不上。
    let rejected: Bool

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.tag)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(item.isMissing || item.error != nil ? .red : .secondary)
                    .lineLimit(2)
            }
            Spacer()
            if updating { ProgressView() }
        }
    }

    private var subtitle: String {
        var parts: [String] = []
        if let version = item.current ?? item.candidate {
            parts.append(bytes(version.size))
            parts.append("更新于 \(version.fetchedAt.formatted(.relative(presentation: .named)))")
        } else {
            parts.append("还没下载")
        }
        if item.candidate != nil, item.current != nil {
            parts.append(rejected ? "新版本和其余名单合起来检查不过，下次启动仍用旧版本" : "有新版本，下次启动使用")
        }
        if let error = item.error {
            parts.append(item.current != nil || item.candidate != nil ? "更新失败，仍可使用旧版本：\(error)" : error)
        }
        return parts.joined(separator: " · ")
    }
}

/// 一次更新的结果摘要。
private struct ReportSummary: View {
    let report: ResourceReport

    var body: some View {
        let failed = report.items.filter { !$0.ok }
        let changed = report.items.filter(\.changed)
        VStack(alignment: .leading, spacing: 2) {
            if report.items.isEmpty {
                Text("都已经是最新的。")
            } else {
                Text("更新了 \(report.items.count) 份：\(changed.count) 份有新版本，\(failed.count) 份失败。")
            }
            if !report.rejected.isEmpty {
                Text("\(report.rejected.joined(separator: "、")) 的新版本和其余名单合起来检查不过，下次启动仍用旧版本。")
                    .foregroundStyle(.orange)
            }
            if let error = report.checkError {
                Text("下次启动会失败：\(error)").foregroundStyle(.red)
            } else if !report.missing.isEmpty {
                Text("还没下载：\(report.missing.joined(separator: "、"))").foregroundStyle(.red)
            }
        }
    }
}

/// 一份名单的详情。
private struct ResourceDetailPage: View {
    @ObservedObject var vpn: TunnelController
    @ObservedObject var store: ResourceStore
    let tag: String

    var body: some View {
        Form {
            if let item = store.items.first(where: { $0.tag == tag }) {
                Section {
                    LabeledContent("地址") { Text(item.url).textSelection(.enabled) }
                    LabeledContent("刷新间隔", value: Duration.seconds(item.interval).formatted(.units(allowed: [.days, .hours, .minutes])))
                    LabeledContent("下载经过", value: item.detour ?? "直连")
                }
                version("当前版本", item.current)
                if item.candidate != nil {
                    let rejected = store.isRejected(item)
                    version(rejected ? "新版本（检查不过，下次启动不会使用）" : "新版本（下次启动使用）", item.candidate)
                }
                Section {
                    if let checked = item.checkedAt {
                        LabeledContent("上次检查", value: checked.formatted(date: .abbreviated, time: .standard))
                    }
                    if let due = item.due {
                        LabeledContent("预计下次检查", value: due.formatted(date: .abbreviated, time: .shortened))
                    }
                    if let error = item.error {
                        Text(error).foregroundStyle(.red).textSelection(.enabled)
                    }
                } footer: {
                    Text("隧道运行时扩展按刷新间隔检查；隧道没开时不会自动检查。")
                }
                Section {
                    if store.updating.contains(tag) {
                        Button("取消更新", systemImage: "xmark.circle", role: .cancel) { cancel() }
                    } else {
                        Button("更新", systemImage: "arrow.down.circle") {
                            Task { await store.update(tags: [tag], all: true) }
                        }
                        .disabled(store.isUpdating)
                    }
                }
            } else {
                Text("配置里已经没有这份规则集").foregroundStyle(.secondary)
            }
        }
        .navigationTitle(tag)
        .navigationBarTitleDisplayMode(.inline)
    }

    private func cancel() {
        if vpn.preparingResources { vpn.cancelPreparing() } else { store.cancelUpdate() }
    }

    @ViewBuilder
    private func version(_ title: String, _ version: ResourceVersion?) -> some View {
        Section(title) {
            if let version {
                LabeledContent("大小", value: bytes(version.size))
                LabeledContent("下载时间", value: version.fetchedAt.formatted(date: .abbreviated, time: .standard))
                LabeledContent("上次确认", value: version.validatedAt.formatted(date: .abbreviated, time: .standard))
            } else {
                Text("还没下载").foregroundStyle(.red)
            }
        }
    }
}
