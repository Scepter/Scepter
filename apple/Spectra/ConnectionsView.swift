import SwiftUI

/// 连接页：活跃的和最近关闭的连接，点开看详情，可以关闭（docs/design/connections.md）。
struct ConnectionsView: View {
    @ObservedObject var vpn: TunnelController
    @ObservedObject var feed: ConnectionFeed
    @State private var showing = Showing.active
    @State private var search = ""
    /// 弹出"全部关闭"确认框时显示的运行：确认时已经换了运行就不执行。
    @State private var closingAllRun: UUID?

    enum Showing: Hashable { case active, closed }

    private var shown: [Connection] {
        let list = showing == .active ? feed.active : feed.closed
        let words = search.trimmingCharacters(in: .whitespaces)
        guard !words.isEmpty else { return list }
        return list.filter { $0.searchText.localizedCaseInsensitiveContains(words) }
    }

    var body: some View {
        List {
            Picker("显示", selection: $showing) {
                Text("活跃 \(feed.active.count)").tag(Showing.active)
                Text("最近关闭 \(feed.closed.count)").tag(Showing.closed)
            }
            .pickerStyle(.segmented)
            .listRowBackground(Color.clear)

            if vpn.status != .connected {
                Text("隧道没有运行").foregroundStyle(.secondary)
            }
            if let error = feed.syncError { Text("没有同步上：\(error)").foregroundStyle(.orange) }
            if let error = feed.actionError { Text(error).foregroundStyle(.red) }
            if showing == .closed, feed.historyGap {
                Text("有些关闭记录已经被挤掉了，这里不完整").font(.footnote).foregroundStyle(.secondary)
            }

            if let run = feed.run {
                ForEach(shown) { connection in
                    let key = ConnectionKey(run: run, id: connection.id)
                    NavigationLink(value: key) {
                        ConnectionRow(connection: connection, speed: feed.speeds[connection.id])
                    }
                        .swipeActions {
                            if connection.phase != "closed" {
                                Button("关闭", role: .destructive) { feed.close(key) }
                            }
                        }
                }
            }
        }
        .navigationTitle("连接")
        .searchable(text: $search, prompt: "目标、域名、出站、规则")
        .navigationDestination(for: ConnectionKey.self) { key in ConnectionDetail(feed: feed, key: key) }
        .toolbar {
            Button("全部关闭", role: .destructive) { closingAllRun = feed.run }
                .disabled(feed.active.isEmpty)
        }
        .confirmationDialog(
            "关闭所有连接？",
            isPresented: Binding(get: { closingAllRun != nil }, set: { if !$0 { closingAllRun = nil } }),
            titleVisibility: .visible
        ) {
            Button("全部关闭", role: .destructive) {
                if let run = closingAllRun { feed.closeAll(run: run) }
            }
        } message: {
            Text("应用一般会自己重新连接。")
        }
        .task { await feed.watch() }
    }
}

private struct ConnectionRow: View {
    let connection: Connection
    /// 活跃连接的速度（有的话显示速度，否则显示累计字节）。
    let speed: TrafficSpeed?

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(connection.title).lineLimit(1).truncationMode(.middle)
                Spacer()
                Text(connection.network.uppercased()).font(.caption2.monospaced()).foregroundStyle(.secondary)
            }
            HStack {
                Text(connection.route).lineLimit(1).truncationMode(.middle)
                Spacer()
                Text(speed.map(speedText) ?? "↑\(bytes(connection.upload)) ↓\(connection.download.map(bytes) ?? "—")")
                    .monospacedDigit()
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
    }
}

/// 一条连接的详情。连接结束后还能看（从最近关闭里找）；被挤出最近关闭了、换了运行就说一声。
/// 自己也算一个在看的页面：从列表点进来后列表的 `.task` 可能已经结束，详情照样每秒更新。
private struct ConnectionDetail: View {
    @ObservedObject var feed: ConnectionFeed
    let key: ConnectionKey

    var body: some View {
        content.task { await feed.watch() }
    }

    @ViewBuilder private var content: some View {
        if let c = feed.connection(key) {
            Form {
                Section("概况") {
                    LabeledContent("状态", value: c.status)
                    if let error = c.error { LabeledContent("错误", value: error) }
                    LabeledContent("网络", value: c.network.uppercased())
                    LabeledContent("入站", value: c.inbound)
                    LabeledContent("来源", value: c.source)
                    LabeledContent("开始", value: date(c.start).formatted(date: .omitted, time: .standard))
                    if let end = c.end {
                        LabeledContent("结束", value: date(end).formatted(date: .omitted, time: .standard))
                    }
                }
                Section("目标") {
                    LabeledContent("目标", value: c.destination)
                    if let domain = c.domain {
                        LabeledContent(c.domainSource == "fake-ip" ? "域名（fake-ip）" : "域名（反查提示）", value: domain)
                    }
                    if let override = c.override { LabeledContent("改写成", value: override) }
                    if let resolved = c.resolved {
                        LabeledContent("路由时解析", value: resolved.ips.isEmpty ? "没有地址" : resolved.ips.joined(separator: "\n"))
                        LabeledContent("DNS 服务器", value: resolved.server)
                    }
                }
                Section("路由") {
                    LabeledContent("规则", value: c.rule ?? "—")
                    LabeledContent("出站", value: c.chain.isEmpty ? "—" : c.chain.joined(separator: " → "))
                }
                Section {
                    if let speed = feed.speeds[key.id] {
                        LabeledContent("速度", value: speedText(speed)).monospacedDigit()
                    }
                    LabeledContent("上行", value: bytes(c.upload))
                    LabeledContent("下行", value: c.download.map(bytes) ?? "无法单独统计")
                } header: {
                    Text("流量")
                } footer: {
                    if c.download == nil {
                        Text("这个 UDP flow 的下行没法单独统计：和别的 flow 共用通道时分不清哪些回包是它的，通道没建好时还不知道。")
                    }
                }
                if c.phase != "closed" {
                    Button("关闭连接", role: .destructive) { feed.close(key) }
                }
            }
            .textSelection(.enabled)
            .navigationTitle(c.title)
            .navigationBarTitleDisplayMode(.inline)
        } else {
            ContentUnavailableView("连接已经不在记录里了", systemImage: "clock.arrow.circlepath")
        }
    }
}

private extension Connection {
    /// 列表里的标题：有域名用域名（带端口），否则是目标地址。
    var title: String {
        guard let domain else { return destination }
        let port = destination.split(separator: ":").last.map(String.init) ?? ""
        return port.isEmpty ? domain : "\(domain):\(port)"
    }

    /// 出站链，还没路由完时是状态。
    var route: String {
        if !chain.isEmpty { return chain.joined(separator: " → ") }
        return phase == "closed" ? (error ?? "没有路由") : "路由中"
    }

    var status: String {
        switch phase {
        case "connecting": return "连接中"
        case "active": return "活跃"
        default:
            switch reason {
            case "done": return "已结束"
            case "error": return "出错结束"
            case "closed": return "被关闭"
            case "idle": return "空闲结束"
            case "network-changed": return "换网时关闭"
            case "stopped": return "隧道停止"
            default: return reason ?? "已结束"
            }
        }
    }

    var searchText: String {
        ([destination, domain, override, rule, source, inbound] + chain.map(Optional.some))
            .compactMap { $0 }
            .joined(separator: " ")
    }
}

func bytes(_ count: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: count), countStyle: .binary)
}

/// `↑12 KB/s ↓1.3 MB/s`，下行没法算时是 `—`。
func speedText(_ speed: TrafficSpeed) -> String {
    let rate = { (value: Double) in bytes(UInt64(max(value, 0).rounded())) + "/s" }
    return "↑\(rate(speed.upload)) ↓\(speed.download.map(rate) ?? "—")"
}

private func date(_ ms: UInt64) -> Date {
    Date(timeIntervalSince1970: Double(ms) / 1000)
}
