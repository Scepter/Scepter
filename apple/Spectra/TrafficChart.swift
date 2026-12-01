import Charts
import SwiftUI

/// 隧道页的流量：现在的上下行速度、这次运行一共的字节，和最近一分钟的速度图（见 TrafficFeed）。
struct TrafficSection: View {
    @ObservedObject var traffic: TrafficFeed

    var body: some View {
        Section {
            LabeledContent("速度", value: traffic.speed.map(speedText) ?? "—")
                .monospacedDigit()
            if let stats = traffic.stats {
                LabeledContent("本次共计", value: "↑\(bytes(stats.upload)) ↓\(bytes(stats.download))")
                    .monospacedDigit()
                LabeledContent("连接", value: "TCP \(stats.tcpConnections) · UDP \(stats.udpFlows)")
            }
            TrafficChart(points: traffic.points, now: traffic.latest)
                .frame(height: 160)
            if let error = traffic.error { Text(error).foregroundStyle(.orange) }
        } header: {
            Text("流量")
        } footer: {
            Text("只记页面开着时的；中间断开的地方是没在看、或者没读到。")
        }
    }
}

/// 最近一分钟的上下行速度。每一段连续的读数一条线，缺口处断开。
private struct TrafficChart: View {
    let points: [TrafficPoint]
    let now: Double

    var body: some View {
        Chart {
            ForEach(points) { point in
                line(point, "上行", point.upload)
                line(point, "下行", point.download)
            }
        }
        .chartXScale(domain: (now - TrafficFeed.window)...now)
        .chartXAxis(.hidden)
        .chartYAxis {
            AxisMarks(position: .trailing) { value in
                AxisGridLine()
                AxisValueLabel {
                    if let rate = value.as(Double.self) { Text(bytes(UInt64(max(rate, 0))) + "/s") }
                }
            }
        }
        .chartForegroundStyleScale(["上行": Color.orange, "下行": Color.blue])
        .chartLegend(position: .top, alignment: .leading)
    }

    private func line(_ point: TrafficPoint, _ direction: String, _ rate: Double) -> some ChartContent {
        LineMark(x: .value("时间", point.time), y: .value("速度", rate), series: .value("段", "\(direction)\(point.segment)"))
            .foregroundStyle(by: .value("方向", direction))
            .interpolationMethod(.monotone)
    }
}
