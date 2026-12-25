import SwiftUI

/// 规则集（写了 url 的名单）：现在的内容、更新一份或全部。不开 VPN 也能用，见 `RuleSetStore`。
struct RuleSetsPage: View {
    @ObservedObject var vpn: TunnelController
    @ObservedObject var store: RuleSetStore

    var body: some View {
        Form {
            if store.items.isEmpty {
                Section {
                    if let error = store.error {
                        Text(error).foregroundStyle(.red)
                    } else if store.loaded {
                        Text("配置里没有远程规则集（rule-sets 里写 url 的名单）。")
                            .foregroundStyle(.secondary)
                    } else {
                        ProgressView().frame(maxWidth: .infinity)
                    }
                }
            } else {
                Section {
                    ForEach(store.items) { item in
                        NavigationLink {
                            RuleSetDetailPage(store: store, tag: item.tag)
                        } label: {
                            RuleSetRow(item: item)
                        }
                        .swipeActions {
                            Button("更新", systemImage: "arrow.clockwise") { store.update(item.tag) }
                                .tint(.accentColor)
                                .disabled(!store.canUpdate || item.updating)
                        }
                    }
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        if let error = store.error { Text(error).foregroundStyle(.red) }
                        Text(vpn.confirmedOffline
                            ? "更新后下次启动隧道时使用。还没下载的，启动时会先下载，下载好才连上。" : "更新后新的连接马上使用，已有的连接不受影响。")
                    }
                }
            }
        }
        .navigationTitle("规则集")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            Button("全部更新", systemImage: "arrow.clockwise") { store.update(nil) }
                .disabled(!store.canUpdate || store.items.allSatisfy(\.updating))
        }
        .task { await store.watch() }
    }
}

private struct RuleSetRow: View {
    let item: RuleSetState

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.tag)
                Text(item.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let error = item.error {
                    Text("更新失败：\(error)")
                        .font(.caption)
                        .foregroundStyle(.red)
                        .lineLimit(2)
                }
            }
            Spacer()
            if item.updating { ProgressView() }
        }
    }
}

private struct RuleSetDetailPage: View {
    @ObservedObject var store: RuleSetStore
    let tag: String

    var body: some View {
        Form {
            if let item = store.items.first(where: { sameTag($0.tag, tag) }) {
                Section {
                    LabeledContent("条目", value: item.entries.map { $0.formatted() } ?? "还没下载")
                    if let size = item.size { LabeledContent("大小", value: bytes(size)) }
                    if let checked = item.checkedAt { LabeledContent("上次更新", value: time(checked)) }
                    if let next = item.nextAt { LabeledContent("下次更新", value: time(next)) }
                }
                if let error = item.error {
                    Section("更新失败") {
                        Text(error).foregroundStyle(.red).textSelection(.enabled)
                    }
                }
                Section {
                    LabeledContent("地址") { Text(item.url).textSelection(.enabled) }
                    LabeledContent(
                        "更新间隔",
                        value: Duration.seconds(item.interval).formatted(.units(allowed: [.days, .hours, .minutes]))
                    )
                    LabeledContent("下载经过", value: item.detour ?? "直连")
                }
                Section {
                    Button {
                        store.update(tag)
                    } label: {
                        HStack {
                            Label("更新", systemImage: "arrow.clockwise")
                            Spacer()
                            if item.updating { ProgressView() }
                        }
                    }
                    .disabled(!store.canUpdate || item.updating)
                } footer: {
                    if let error = store.error { Text(error).foregroundStyle(.red) }
                }
            } else {
                Text("配置里没有这份规则集").foregroundStyle(.secondary)
            }
        }
        .navigationTitle(tag)
        .navigationBarTitleDisplayMode(.inline)
        .task { await store.watch() }
    }

    private func time(_ date: Date) -> String {
        date.formatted(date: .abbreviated, time: .shortened)
    }
}

private extension RuleSetState {
    /// 列表里的一行说明。
    var summary: String {
        guard let entries else { return "还没下载" }
        var parts = ["\(entries.formatted()) 条"]
        if let checkedAt { parts.append("\(checkedAt.formatted(.relative(presentation: .named)))更新") }
        return parts.joined(separator: " · ")
    }
}
