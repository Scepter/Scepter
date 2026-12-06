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
                    HomeThroughputChart(
                        points: isShown ? traffic.points : [], latest: traffic.latest, clock: traffic.clock,
                        scale: traffic.scale, generation: traffic.generation, placeholder: placeholder
                    )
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
        let totals = isShown ? traffic.totals : nil
        return HStack(spacing: 0) {
            total("连接", totals.map { "\($0.connections)" })
            total("已下载", totals.map { bytes($0.download) })
            total("已上传", totals.map { bytes($0.upload) })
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

/// 最近一分钟：下行是填充的面积，上行是线。内核每秒都有数（没流量的秒是 0），线是连续的。
///
/// 图比内核晚 `TrafficFeed.delay` 秒画（docs/design/connections.md 第 7 节）：新的一秒在画到它之前就已经读到了，
/// 线一直连到右边缘、按时钟平滑地往左走。读数迟到时右边缘停在最后一个已知的点上，到了再接着走；没有新的读数
/// （重新连接、读失败）时画到那里就停，不再按帧刷新。
/// 不知道内核的时钟（旧版本的扩展）、减弱动态效果、低电量时不滚动，每读到新的一秒走一格。
private struct HomeThroughputChart: View {
    let points: [TrafficPoint]
    /// 已经知道的最后一个时间（内核的秒）：右边缘不超过它。
    let latest: Double
    let clock: TrafficClock?
    let scale: TrafficScale
    /// 图从头来过时变（`TrafficFeed.generation`）：播放的位置不接着上一次的。
    let generation: Int
    let placeholder: String

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @State private var visible = false
    @State private var playhead = Playhead()

    var body: some View {
        if let first = points.first?.time {
            let animated = clock != nil && !reduceMotion && !ProcessInfo.processInfo.isLowPowerModeEnabled
            let playing = animated && visible && scenePhase == .active
            TimelineView(FrameSchedule(until: playing ? stopDate() : nil)) { timeline in
                let now = ContinuousClock.now
                // 系统要求低频刷新（比如常亮显示）时不会再有下一帧：直接画到最后
                let live = animated && timeline.cadence == .live
                // 第一个点到了就画出来（停在它那里等缓冲攒够），不空等一个缓冲的时间
                let target = live
                    ? min(latest, max(first, (clock?.kernelTime(at: now) ?? latest) - TrafficFeed.delay))
                    : latest
                let right = playhead.advance(to: target, generation: generation)
                let ceiling = live ? scale.value(at: now) : scale.target
                Canvas { context, size in
                    draw(in: &context, size: size, right: right, ceiling: ceiling)
                }
            }
            // 每读到新的一秒换一个时间线：停了的（画到了已知的最后一个点）一定会重新开始按帧刷新
            .id(latest)
            .onAppear { visible = true }
            .onDisappear { visible = false }
            .accessibilityElement()
            .accessibilityLabel("最近一分钟的实时速度")
        } else {
            Text(placeholder)
                .font(.footnote)
                .foregroundStyle(.tertiary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    /// 播到哪一刻就可以停了：右边缘到了已知的最后一个点，纵轴也过渡完。新的读数到了，这里重新算，接着播。
    private func stopDate() -> Date {
        let now = ContinuousClock.now
        var end = now
        if let clock {
            let remaining = latest + TrafficFeed.delay - clock.kernelTime(at: now)
            end = max(end, now + .milliseconds(Int(max(remaining, 0) * 1000)))
        }
        if let settles = scale.settles { end = max(end, settles) }
        return Date.now.addingTimeInterval((end - now).seconds)
    }

    private func draw(in context: inout GraphicsContext, size: CGSize, right: Double, ceiling: Double) {
        let left = right - TrafficFeed.window
        let lineWidth = 2.0
        // 线宽的一半留在上下，0 的线不被切掉一半。超过上限的（纵轴还在放大）由裁剪切掉，不压扁
        let inset = lineWidth / 2
        let place = { (time: Double, value: Double) in
            CGPoint(
                x: (time - left) / TrafficFeed.window * size.width,
                y: size.height - inset - value / ceiling * (size.height - 2 * inset)
            )
        }
        context.clip(to: Path(CGRect(origin: .zero, size: size)))
        let download = polyline(\.download, from: left, to: right).map { place($0.x, $0.y) }
        let upload = polyline(\.upload, from: left, to: right).map { place($0.x, $0.y) }

        if let start = download.first, let end = download.last {
            var area = Path()
            area.addLines(download)
            area.addLine(to: CGPoint(x: end.x, y: size.height))
            area.addLine(to: CGPoint(x: start.x, y: size.height))
            area.closeSubpath()
            context.fill(area, with: .linearGradient(
                Gradient(colors: [Color.blue.opacity(0.3), Color.blue.opacity(0.02)]),
                startPoint: .zero, endPoint: CGPoint(x: 0, y: size.height)
            ))
        }
        let style = StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round)
        for (line, color) in [(download, Color.blue), (upload, Color.orange)] {
            if line.count == 1 {
                // 只有一个点（刚连上的第一秒）连不成线：画成点，马上有东西
                let center = line[0]
                context.fill(Path(ellipseIn: CGRect(x: center.x - 2, y: center.y - 2, width: 4, height: 4)), with: .color(color))
            } else if line.count > 1 {
                var path = Path()
                path.addLines(line)
                context.stroke(path, with: .color(color), style: style)
            }
        }
    }

    /// 横轴 `[left, right]` 里的折线（左边多带一个点，从画面外连进来），右边缘落在两个点之间时截到右边缘为止。
    /// 用折线不用平滑曲线：每一段只由两头的点决定，画出来之后不会因为后面来了新的点而变形（压着时间画时，
    /// 最新的那一段在下一个点到之前就已经看得见了）。坐标是 (时间, 值)。
    private func polyline(_ value: KeyPath<TrafficPoint, Double>, from left: Double, to right: Double) -> [CGPoint] {
        guard let last = points.lastIndex(where: { $0.time <= right }) else { return [] }
        let first = points.lastIndex(where: { $0.time <= left }) ?? 0
        guard first <= last else { return [] }
        var line = points[first...last].map { CGPoint(x: $0.time, y: $0[keyPath: value]) }
        if last + 1 < points.count, points[last].time < right {
            let (a, b) = (points[last], points[last + 1])
            let u = (right - a.time) / (b.time - a.time)
            line.append(CGPoint(x: right, y: a[keyPath: value] + (b[keyPath: value] - a[keyPath: value]) * u))
        }
        return line
    }
}

/// 图的右边缘只往前走：换锚、从不滚动切到滚动时，算出来的位置可能比已经画过的早一点，这时停在原地等它追上，
/// 不往回退。图从头来过（`generation` 变了）时重新开始。只在画的时候用，不触发刷新。
private final class Playhead {
    private var generation: Int?
    private var shown = 0.0

    func advance(to target: Double, generation: Int) -> Double {
        if generation != self.generation {
            self.generation = generation
            shown = target
        } else {
            shown = max(shown, target)
        }
        return shown
    }
}

/// 按帧刷新到 `until` 为止（最多 30 帧），之后不再刷新；没有 `until` 只画一帧。系统要求低频刷新时（比如常亮显示）也只画一帧。
private struct FrameSchedule: TimelineSchedule {
    let until: Date?

    func entries(from start: Date, mode: TimelineScheduleMode) -> AnyIterator<Date> {
        let end = mode == .lowFrequency ? nil : until
        var next: Date?
        return AnyIterator {
            guard let current = next else {
                next = start
                return start
            }
            guard let end, current < end else { return nil }
            let following = min(current.addingTimeInterval(1.0 / 30), end)
            next = following
            return following
        }
    }
}
