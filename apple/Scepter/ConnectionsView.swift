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

    /// 只用属于现在这次连接的（`ConnectionFeed.isCurrent`）：重连后、确认离线后，上一次的表不当成现在的。
    private var active: [Connection] { feed.isCurrent ? feed.active : [] }
    private var closed: [Connection] { feed.isCurrent ? feed.closed : [] }

    private var shown: [Connection] {
        let list = showing == .active ? active : closed
        let words = search.trimmingCharacters(in: .whitespaces)
        guard !words.isEmpty else { return list }
        return list.filter { $0.searchText.localizedCaseInsensitiveContains(words) }
    }

    var body: some View {
        List {
            // 只在确实没开着时说，连接中、重新连接时不说
            if vpn.confirmedOffline {
                Text("隧道没有运行").foregroundStyle(.secondary)
            }
            if let error = feed.syncError { Text("没有同步上：\(error)").foregroundStyle(.orange) }
            if let error = feed.actionError { Text(error).foregroundStyle(.red) }
            if showing == .closed, feed.historyGap {
                Text("有些关闭记录已经被挤掉了，这里不完整").font(.footnote).foregroundStyle(.secondary)
            }

            // 只显示这一次连接的：重连后回到页面时，上一次连接的表不当成现在的（新的一轮读完就出来）
            if let run = feed.run, feed.isCurrent {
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
        // 标题是现在看的那一组，点标题弹出菜单切换
        .navigationTitle(showing == .active ? "活跃连接" : "最近关闭")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarTitleMenu {
            Picker("显示", selection: $showing) {
                Text("活跃 \(active.count)").tag(Showing.active)
                Text("最近关闭 \(closed.count)").tag(Showing.closed)
            }
        }
        .searchable(text: $search, prompt: "目标、域名、出站、规则")
        .navigationDestination(for: ConnectionKey.self) { key in ConnectionDetail(vpn: vpn, feed: feed, key: key) }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("全部关闭", systemImage: "xmark.circle", role: .destructive) { closingAllRun = feed.run }
                    .disabled(active.isEmpty)
            }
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
    /// 活跃连接的速度。
    let speed: TrafficSpeed?

    /// 活跃的一直显示速度（还没算出来是 —），关闭的显示累计字节：同一行不在两种单位之间来回换。
    private var traffic: String {
        guard connection.phase == "closed" else {
            return speed.map(speedText) ?? "↑— ↓—"
        }
        return "↑\(bytes(connection.upload)) ↓\(connection.download.map(bytes) ?? "—")"
    }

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
                Text(traffic)
                    .monospacedDigit()
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
    }
}

/// 一条连接的详情。连接结束后还能看（从最近关闭里找）；确实不在了（被挤出最近关闭、换了运行）才说一声，
/// 暂时找不到（关闭记录还没读到、隧道正在重新连接）时保持上一次的样子。
/// 自己也算一个在看的页面：从列表点进来后列表的 `.task` 可能已经结束，详情照样每秒更新。
private struct ConnectionDetail: View {
    /// 看着它：重连、确认离线时马上按新的状态判断（见 ConnectionFeed.connection）。
    @ObservedObject var vpn: TunnelController
    @ObservedObject var feed: ConnectionFeed
    let key: ConnectionKey
    @State private var last: Connection?
    /// 确认过不在了：之后重连、新的一轮还没读完（又是"还不确定"）时也不再显示旧的。
    @State private var gone = false

    var body: some View {
        content
            .task { await feed.watch() }
            // 记住最近一次找到的，还不确定时接着显示它
            .onChange(of: found, initial: true) { if let found { last = found } }
            .onChange(of: isGone, initial: true) { if isGone { gone = true } }
    }

    private var found: Connection? {
        if case .found(let connection) = feed.connection(key) { return connection }
        return nil
    }

    private var isGone: Bool {
        if case .gone = feed.connection(key) { return true }
        return false
    }

    /// 现在要显示的：找到了是最新的，还不确定时是上一次的，确实不在了是 nil。
    private var shown: Connection? {
        if gone { return nil }
        return switch feed.connection(key) {
        case .found(let connection): connection
        case .unresolved: last
        case .gone: nil
        }
    }

    @ViewBuilder private var content: some View {
        if let c = shown {
            Form {
                Section("概况") {
                    LabeledContent("状态", value: c.status)
                    if let error = c.error { LabeledContent("错误", value: error) }
                    LabeledContent("网络", value: c.network.uppercased())
                    if let echoId = c.echoId {
                        LabeledContent("Echo ID", value: String(echoId))
                    }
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
                        LabeledContent(domainLabel(c.domainSource), value: domain)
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
                    if let via = c.via, !via.isEmpty {
                        LabeledContent("经过", value: via.joined(separator: " → "))
                    }
                }
                Section {
                    if c.phase != "closed" {
                        LabeledContent("速度", value: feed.speeds[key.id].map(speedText) ?? "—").monospacedDigit()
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
        } else if gone || isGone {
            ContentUnavailableView("连接已经不在记录里了", systemImage: "clock.arrow.circlepath")
        } else {
            // 还不确定、手上也没有上一次的：什么都不显示，读到了直接出内容
            Color.clear
        }
    }
}

private extension Connection {
    /// 列表里的标题：有域名用域名（带端口；ICMP 没有端口），否则是目标地址。
    var title: String {
        guard let domain else { return destination }
        if network == "icmp" { return domain }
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
            case "reloaded": return "重载配置时关闭"
            case "stopped": return "隧道停止"
            case "rejected": return "规则拒绝"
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

private func date(_ ms: UInt64) -> Date {
    Date(timeIntervalSince1970: Double(ms) / 1000)
}

/// 目标域名那一行的标题：域名是怎么来的（fake-ip 换回的、反查的提示、从首包嗅出的）。
private func domainLabel(_ source: String?) -> String {
    switch source {
    case "fake-ip": return "域名（fake-ip）"
    case "tls": return "域名（嗅探 TLS）"
    case "http": return "域名（嗅探 HTTP）"
    case "quic": return "域名（嗅探 QUIC）"
    default: return "域名（反查提示）"
    }
}
