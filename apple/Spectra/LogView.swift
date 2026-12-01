import SwiftUI

/// 日志页：实时（扩展进程的日志缓冲）和文件（告警、错误和生命周期）两个来源，见 LogFeed。
struct LogView: View {
    @ObservedObject var vpn: TunnelController
    @ObservedObject var feed: LogFeed
    /// 只显示不低于这个级别的（只是显示的过滤，记不记由扩展的过滤规则决定）。
    @State private var minimum = Level.info
    /// 停在最底下：有新日志时跟着滚到底。往上翻看时不动，回到底部又接着跟。
    @State private var following = true
    @State private var scrollPhase = ScrollPhase.idle

    /// 数和内核的级别一样（SPECTRA_LOG_*），越小越严重；「全部」连 trace 也显示。
    enum Level: Int, CaseIterable, Identifiable {
        case error = 1, warn, info, all = 5

        var id: Int { rawValue }
        var title: String {
            switch self {
            case .error: "错误"
            case .warn: "告警"
            case .info: "信息"
            case .all: "全部"
            }
        }

        static func of(_ name: String) -> Int {
            switch name {
            case "error": 1
            case "warn": 2
            case "info": 3
            case "debug": 4
            default: 5
            }
        }
    }

    private static let time: Date.FormatStyle = .dateTime.hour(.twoDigits(amPM: .omitted)).minute().second()
        .secondFraction(.fractional(3))

    private var text: String {
        switch feed.source {
        case .file:
            return feed.fileText
        case .live:
            return feed.records
                .filter { Level.of($0.level) <= minimum.rawValue }
                .map { record in
                    let time = Date(timeIntervalSince1970: Double(record.time) / 1000).formatted(Self.time)
                    return "\(time) [\(record.level.uppercased())] \(record.message)"
                }
                .joined(separator: "\n")
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Picker("来源", selection: $feed.source) {
                Text("实时").tag(LogFeed.Source.live)
                Text("文件").tag(LogFeed.Source.file)
            }
            .pickerStyle(.segmented)
            if feed.source == .live {
                Picker("级别", selection: $minimum) {
                    ForEach(Level.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                if feed.gap { Text("有日志没读到（扩展里的缓冲满了，挤掉了旧的）").font(.footnote).foregroundStyle(.secondary) }
            } else {
                Text("文件里只有告警、错误和隧道的启动、停止，隧道没在运行时也能看。").font(.footnote).foregroundStyle(.secondary)
            }
            if feed.source == .live, vpn.confirmedOffline {
                Text("隧道没有运行，看「文件」里的告警和生命周期").font(.footnote).foregroundStyle(.secondary)
            } else if let error = feed.source == .live ? feed.liveError : feed.fileError {
                Text(error).foregroundStyle(.red)
            }
            Divider()
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(verbatim: text)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                        Color.clear.frame(height: 1).id("bottom")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                // 只管第一次显示停在底部；之后跟不跟由 following 决定
                .defaultScrollAnchor(.bottom, for: .initialOffset)
                .onScrollPhaseChange { _, phase in scrollPhase = phase }
                // 只看用户自己滚动的结果：新内容撑高、程序滚到底时位置也会变，那不算离开底部
                .onScrollGeometryChange(for: Bool.self) { geometry in
                    geometry.contentOffset.y + geometry.containerSize.height >= geometry.contentSize.height - 24
                } action: { _, atBottom in
                    if scrollPhase != .idle { following = atBottom }
                }
                .onChange(of: text) {
                    if following { proxy.scrollTo("bottom", anchor: .bottom) }
                }
                // 换了来源是另一份内容，从底部开始看
                .onChange(of: feed.source) {
                    following = true
                    proxy.scrollTo("bottom", anchor: .bottom)
                }
            }
        }
        .padding(.horizontal)
        .navigationTitle("日志")
        .toolbar {
            Button(feed.paused ? "继续" : "暂停") { feed.paused.toggle() }
            Button("清空") {
                let source = feed.source
                // 清空后是空的，自然在底部：接着跟新日志
                following = true
                Task { await feed.clear(source) }
            }
        }
        .task { await feed.watch() }
    }
}
