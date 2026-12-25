import SwiftUI

/// 状态卡片下半部分的出站模式：选中的占两份宽、显示名字，其余各占一份、只显示图标。
/// 只用淡色：卡片里实心的颜色只留给启动、停止的按钮。
struct OutboundModeSelector: View {
    let selection: OutboundMode
    let select: (OutboundMode) -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .body) private var cardHeight = 44.0
    @ScaledMetric(relativeTo: .title3) private var iconWidth = 24.0

    var body: some View {
        GeometryReader { geometry in
            let collapsedWidth = max(0, geometry.size.width - 20) / 4

            HStack(spacing: 10) {
                ForEach(OutboundMode.allCases, id: \.self) { mode in
                    card(mode, collapsedWidth: collapsedWidth)
                }
            }
            // 每张卡片只写终态，宽度、位置、淡入淡出和颜色由 SwiftUI 插值。
            // 跟着值走：模式由内核回来的快照改，没有 withAnimation 的事务
            .animation(reduceMotion ? nil : .timingCurve(0.4, 0, 0.2, 1, duration: 0.24), value: selection)
        }
        .frame(height: cardHeight)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("出站模式")
    }

    private func card(_ mode: OutboundMode, collapsedWidth: CGFloat) -> some View {
        let isSelected = selection == mode
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)

        return Button {
            select(mode)
        } label: {
            HStack(spacing: 8) {
                Image(systemName: mode.symbol)
                    .font(.body.weight(.medium))
                    .frame(width: iconWidth)

                Text(mode.title)
                    .font(.subheadline.weight(.semibold))
                    .opacity(isSelected ? 1 : 0)
            }
            .fixedSize()
            // 收起的卡片图标居中、被裁掉的名字溢出到右边；选中的卡片整体居中
            .padding(.leading, isSelected ? 0 : (collapsedWidth - iconWidth) / 2)
            .frame(
                width: collapsedWidth * (isSelected ? 2 : 1),
                height: cardHeight,
                alignment: isSelected ? .center : .leading
            )
            .foregroundStyle(isSelected ? mode.color : Color.secondary)
            .background(
                isSelected ? mode.color.opacity(0.16) : Color(.tertiarySystemFill),
                in: shape
            )
            .clipShape(shape)
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        // 收起的卡片不显示名字，按钮的名字要单独给
        .accessibilityLabel(mode.title)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}

private extension OutboundMode {
    var symbol: String {
        switch self {
        case .rule: "arrow.triangle.branch"
        case .global: "globe"
        case .direct: "arrow.up.right"
        }
    }

    var color: Color {
        switch self {
        case .rule: .blue
        case .global: .purple
        case .direct: .green
        }
    }
}
