import Charts
import SwiftUI

/// 首页的实时流量：上下行速度、最近一分钟的速度图和这次运行的累计（见 TrafficFeed）。整张卡片点进去是连接页。
struct HomeTrafficSection: View {
    @ObservedObject var vpn: TunnelController
    @ObservedObject var traffic: TrafficFeed

    var body: some View {
        Section("实时流量") {
            NavigationLink(value: HomeDestination.connections) {
                VStack(alignment: .leading, spacing: 14) {
                    rates
                    HomeThroughputChart(points: isShown ? traffic.points : [], now: traffic.latest, placeholder: placeholder)
                        .frame(height: 64)
                    Divider()
                    totals
                }
                .padding(.vertical, 6)
            }
            // 卡片是一个模块，不是列表行，不要箭头
            .navigationLinkIndicatorVisibility(.hidden)
        }
    }

    /// 只显示这一次连接的读数：首页不在看时 TrafficFeed 不读，重连、断开后回到首页的第一帧不能是上一次的。
    /// 同一次连接里重新连接期间照样显示保留下来的。
    private var isShown: Bool { !vpn.confirmedOffline && traffic.epoch == vpn.connectionEpoch }

    /// 图上还没有线时显示的：只在确实没开着时写「未连接」。连接中、等第一批数据时留空，不播报过渡状态。
    private var placeholder: String {
        vpn.confirmedOffline ? "未连接" : ""
    }

    private var rates: some View {
        HStack(alignment: .firstTextBaseline, spacing: 24) {
            // 速度只在连着时是现在的
            let speed = isShown && vpn.status == .connected ? traffic.speed : nil
            rateColumn("下载", symbol: "arrow.down", value: speed?.download, color: .blue)
            rateColumn("上传", symbol: "arrow.up", value: speed?.upload, color: .orange)
            Spacer(minLength: 0)
        }
    }

    private func rateColumn(_ title: String, symbol: String, value: Double?, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Label(title, systemImage: symbol)
                .font(.caption.weight(.semibold))
                .foregroundStyle(color)

            Text(value.map(rate) ?? "—")
                .font(.title2.weight(.semibold).monospacedDigit())
                .fontDesign(.rounded)
                .foregroundStyle(value == nil ? Color.secondary : Color.primary)
                .contentTransition(.numericText())
                .animation(.default, value: value)
        }
        .accessibilityElement(children: .combine)
    }

    private var totals: some View {
        let stats = isShown ? traffic.stats : nil
        return HStack(spacing: 0) {
            total("连接", stats.map { "\($0.tcpConnections + $0.udpFlows)" })
            total("已下载", stats.map { bytes($0.download) })
            total("已上传", stats.map { bytes($0.upload) })
        }
    }

    private func total(_ title: String, _ value: String?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)

            Text(value ?? "—")
                .font(.subheadline.weight(.medium).monospacedDigit())
                .contentTransition(.numericText())
                .animation(.default, value: value)
        }
        .lineLimit(1)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

/// 最近一分钟：下行是填充的面积，上行是线。每一段连续的读数各自成线，缺口处断开，不把缺的画成 0。
private struct HomeThroughputChart: View {
    let points: [TrafficPoint]
    /// 最近一次读数的内核时间：横轴固定一分钟，线从右边长出来，不拉伸。
    let now: Double
    let placeholder: String

    /// 只有一个点的段。
    private var lone: Set<Int> {
        Set(Dictionary(grouping: points, by: \.segment).filter { $0.value.count == 1 }.keys)
    }

    var body: some View {
        if !points.isEmpty {
            let lone = lone
            Chart(points) { point in
                AreaMark(
                    x: .value("时间", point.time),
                    y: .value("速度", point.download),
                    series: .value("段", "下载\(point.segment)")
                )
                .foregroundStyle(.linearGradient(
                    colors: [Color.blue.opacity(0.3), Color.blue.opacity(0.02)],
                    startPoint: .top, endPoint: .bottom
                ))
                .interpolationMethod(.monotone)

                line(point, "下载", point.download, .blue)
                line(point, "上传", point.upload, .orange)

                // 一段里只有一个点（刚有第一个速度、缺口之后）连不成线：画成点，马上有东西
                if lone.contains(point.segment) {
                    PointMark(x: .value("时间", point.time), y: .value("速度", point.download))
                        .foregroundStyle(Color.blue)
                        .symbolSize(16)
                    PointMark(x: .value("时间", point.time), y: .value("速度", point.upload))
                        .foregroundStyle(Color.orange)
                        .symbolSize(16)
                }
            }
            .chartXAxis(.hidden)
            .chartYAxis(.hidden)
            .chartXScale(domain: (now - TrafficFeed.window)...now)
            .accessibilityLabel("最近一分钟的实时速度")
        } else {
            Text(placeholder)
                .font(.footnote)
                .foregroundStyle(.tertiary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func line(_ point: TrafficPoint, _ direction: String, _ rate: Double, _ color: Color) -> some ChartContent {
        LineMark(
            x: .value("时间", point.time),
            y: .value("速度", rate),
            series: .value("段", "\(direction)\(point.segment)")
        )
        .foregroundStyle(color)
        .interpolationMethod(.monotone)
    }
}
