import SwiftUI

/// 首页最上面的状态卡片：左边是现在的阶段和一行说明，右边是启动、停止的按钮。
/// 只有连上了才是绿色；过渡的阶段按钮外面转圈。各阶段一样高，切换时下面的内容不跳。
struct TunnelCard: View {
    let phase: TunnelPhase
    let configName: String?
    /// 上一次按启动没成功的原因。
    let failure: String?
    let action: (TunnelPhase.Command) -> Void

    @State private var showingFailure = false
    @ScaledMetric(relativeTo: .title3) private var height = 64.0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(shownFailure == nil ? Color.primary : Color.red)
                    .contentTransition(.opacity)
                detail
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)

            TunnelButton(phase: phase, action: action)
        }
        .frame(minHeight: height)
        .padding(.vertical, 4)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.2), value: phase)
        .alert("启动失败", isPresented: $showingFailure) {
            Button("好", role: .cancel) {}
        } message: {
            Text(failure ?? "")
        }
    }

    private var shownFailure: String? {
        if case .offline = phase { failure } else { nil }
    }

    private var title: String {
        switch phase {
        case .unknown: "Scepter"
        case .offline: shownFailure == nil ? "未连接" : "启动失败"
        case .starting: "正在启动"
        case .loading: "正在加载资源"
        case .connected: "已连接"
        case .reconnecting: "正在重新连接"
        case .stopping: "正在断开"
        }
    }

    @ViewBuilder
    private var detail: some View {
        if let shownFailure {
            // 只放得下两行，点开看完整的
            Button { showingFailure = true } label: {
                Text(shownFailure).multilineTextAlignment(.leading)
            }
            .buttonStyle(.plain)
            .accessibilityHint("查看完整的原因")
        } else {
            switch phase {
            case .unknown: Text("正在读取状态")
            case .offline(canStart: false): Text("先导入配置文件")
            case .offline: Text(configName ?? "")
            case .starting: Text("正在建立隧道")
            case .loading(let missing): Text("下载规则集，还差 \(missing) 份")
            case .connected(let since?):
                Text("已运行 \(Text(since, style: .timer))").monospacedDigit()
            case .connected: Text(configName ?? "")
            case .reconnecting: Text("网络有变化，正在恢复")
            case .stopping: Text("正在关闭隧道")
            }
        }
    }
}

/// 圆形的按钮：没开着是电源，过渡中是取消，连上了是停止。
private struct TunnelButton: View {
    let phase: TunnelPhase
    let action: (TunnelPhase.Command) -> Void

    @ScaledMetric(relativeTo: .title3) private var size = 52.0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Button {
            if let command = phase.command { action(command) }
        } label: {
            Image(systemName: symbol)
                .font(.title3.weight(.semibold))
                .contentTransition(reduceMotion ? .opacity : .symbolEffect(.replace))
                .foregroundStyle(foreground)
                .frame(width: size, height: size)
                .background(background, in: Circle())
                .overlay { if phase.isTransient { SpinningRing(moves: !reduceMotion) } }
                .contentShape(Circle())
        }
        // 列表的一行里：只有按在圆上才算
        .buttonStyle(.borderless)
        .disabled(phase.command == nil)
        .accessibilityLabel(label)
    }

    private var symbol: String {
        switch phase {
        case .unknown, .offline, .stopping: "power"
        case .starting, .loading: "xmark"
        case .connected, .reconnecting: "stop.fill"
        }
    }

    private var foreground: Color {
        switch phase {
        case .offline(canStart: true), .connected: .white
        default: .secondary
        }
    }

    private var background: Color {
        switch phase {
        case .offline(canStart: true): .accentColor
        case .connected: .green
        default: Color(.tertiarySystemFill)
        }
    }

    private var label: String {
        switch phase {
        case .unknown, .offline: "启动"
        case .starting, .loading: "取消启动"
        case .connected, .reconnecting: "停止"
        case .stopping: "正在断开"
        }
    }
}

/// 按钮边上转动的一段弧。减弱动态效果时不转。
private struct SpinningRing: View {
    let moves: Bool
    @State private var turned = false

    var body: some View {
        Circle()
            .inset(by: 1.5)
            .trim(from: 0, to: 0.28)
            .stroke(Color.accentColor, style: StrokeStyle(lineWidth: 3, lineCap: .round))
            .rotationEffect(.degrees(turned ? 360 : 0))
            .animation(moves ? .linear(duration: 1).repeatForever(autoreverses: false) : nil, value: turned)
            .onAppear { turned = moves }
            .accessibilityHidden(true)
    }
}
