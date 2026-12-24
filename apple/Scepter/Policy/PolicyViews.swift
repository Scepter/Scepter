import SwiftUI

/// 卡片和小卡片布局里的分组卡片。也是浮动面板飞出、落回时的复制品（`isTransitionSource`）。
struct PolicyGroupCard: View {
    static let cornerRadius: CGFloat = 20

    let group: PolicyGroup
    /// 小卡片：图标在标题左边，不显示延迟。
    var isCompact = false
    var isTransitionSource = false

    private var subtitle: String {
        group.currentNode?.name ?? group.type.title
    }

    var body: some View {
        Group {
            if isCompact {
                compactContent
            } else {
                regularContent
            }
        }
        .lineLimit(1)
        .padding(isCompact ? 12 : 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .foregroundStyle(Color.primary)
        // 飞行中的底色由面板的 surface 负责（它会溶解成玻璃），复制品不画底色
        .background(isTransitionSource ? Color.clear : Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: Self.cornerRadius, style: .continuous))
        .contentShape(RoundedRectangle(cornerRadius: Self.cornerRadius, style: .continuous))
        .accessibilityElement(children: .combine)
    }

    private var titles: some View {
        PolicyGroupTitles(name: group.name, subtitle: subtitle)
            .policyHeaderPlaceholder(isTransitionSource ? .cardTitles : nil)
    }

    private var icon: some View {
        PolicyGroupIcon(name: group.name)
            .policyHeaderPlaceholder(isTransitionSource ? .cardIcon : nil)
    }

    private var compactContent: some View {
        HStack(spacing: 10) {
            icon
            titles
        }
    }

    private var regularContent: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top) {
                icon

                Spacer(minLength: 8)

                if let text = group.status.text {
                    Text(text)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(group.status.color)
                }
            }

            titles
        }
    }
}

struct PolicyGroupTitles: View {
    let name: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: name)
                .font(.body.weight(.medium))
                .foregroundStyle(Color.primary)

            Text(verbatim: subtitle)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .truncationMode(.middle)
                .contentTransition(.opacity)
        }
        .lineLimit(1)
    }
}

/// 列表布局的分组行，点一下展开、收起。
struct PolicyGroupRow: View {
    let group: PolicyGroup
    let isExpanded: Bool
    let toggle: () -> Void
    /// 不能测速时（隧道没运行）为 nil，不显示测速按钮。
    let testLatency: ((ProbeTarget) -> Void)?

    private var subtitle: String {
        if isExpanded { return group.type.title }
        return group.currentNode?.name ?? group.type.title
    }

    var body: some View {
        HStack(spacing: 12) {
            PolicyGroupIcon(name: group.name)
            PolicyGroupTitles(name: group.name, subtitle: subtitle)

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                if isExpanded {
                    if let testLatency {
                        PolicyLatencyTestButton(group: group, test: testLatency)
                    }
                } else {
                    if let text = group.status.text {
                        Text(text)
                            .font(.footnote.monospacedDigit())
                            .foregroundStyle(group.status.color)
                    }

                    Text("\(group.nodes.count)")
                        .font(.caption2.weight(.medium).monospacedDigit())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 6, style: .continuous))

                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
            }
            .lineLimit(1)
            .fixedSize()
        }
        .contentShape(Rectangle())
        // 用点击手势而不是 Button，里面的测速按钮才能单独点
        .onTapGesture(perform: toggle)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityValue(isExpanded ? "已展开" : "已折叠")
        .accessibilityAction(.default, toggle)
    }
}

/// 分组的成员。手动选择的分组能点；受不受理由 TunnelController 决定，卡片样子不跟着变。
/// 长按出菜单，单独测这一个。
struct PolicyNodeGrid: View {
    let group: PolicyGroup
    let select: (String) -> Void
    /// 不能测速时为 nil，长按没有菜单。
    let testLatency: ((ProbeTarget) -> Void)?

    static let minimumColumnWidth: CGFloat = 150
    static let spacing: CGFloat = 8
    private let columns = [GridItem(.adaptive(minimum: minimumColumnWidth), spacing: spacing)]

    var body: some View {
        let currentID = group.currentNode?.id

        LazyVGrid(columns: columns, spacing: Self.spacing) {
            ForEach(group.nodes) { node in
                let card = PolicyNodeCard(node: node, isCurrent: node.id == currentID)

                Group {
                    if group.type == .select {
                        Button { select(node.name) } label: { card }
                            .buttonStyle(.plain)
                    } else {
                        card
                    }
                }
                .contentShape(.contextMenuPreview, PolicyNodeCard.shape)
                // 外面不能是 List：它把同一行里的几个 contextMenu 并成一个，长按哪张都是第一张的
                .contextMenu {
                    if let testLatency {
                        Button("测速", systemImage: "bolt") { testLatency(node.probe) }
                    }
                } preview: {
                    // 卡片的底色是半透明的，直接浮起来会透出阴影：垫一层不透明的。宽一些，长名字放得下
                    card
                        .frame(width: 260)
                        .background(Color(.secondarySystemGroupedBackground))
                }
            }
        }
    }
}

private struct PolicyNodeCard: View {
    let node: PolicyNode
    let isCurrent: Bool

    static let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)

    var body: some View {
        let shape = Self.shape

        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: node.name)
                .font(.footnote.weight(.medium))
                .foregroundStyle(Color.primary)
                .minimumScaleFactor(0.85)

            HStack(spacing: 6) {
                Text(verbatim: node.typeName)
                    .font(.caption2)
                    .foregroundStyle(isCurrent ? Color.accentColor : .secondary)

                Spacer(minLength: 0)

                // 整组测速中照旧显示上一轮的结果，测完整轮一起换（只有测速按钮转圈）；单独测它时在这里转圈
                if node.isTesting {
                    ProgressView()
                        .controlSize(.mini)
                        .accessibilityLabel("正在测速")
                } else if let text = node.status.text {
                    Text(text)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(node.status.color)
                        .contentTransition(.numericText())
                }
            }
            .frame(minHeight: 14)
        }
        .lineLimit(1)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(isCurrent ? Color.accentColor.opacity(0.12) : Color(.tertiarySystemFill), in: shape)
        .overlay {
            if isCurrent {
                shape.strokeBorder(Color.accentColor, lineWidth: 1)
            }
        }
        .contentShape(shape)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isCurrent ? .isSelected : [])
    }
}

/// 标签布局顶上横向滚动的分组标签，选中的填色并滚到中间。
struct PolicyGroupTabBar: View {
    let groups: [PolicyGroup]
    let selectedID: PolicyGroup.ID?
    let select: (PolicyGroup.ID) -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView(.horizontal) {
                // 放在一个容器里，相邻的胶囊按下、换色时能融在一起
                GlassEffectContainer(spacing: 8) {
                    HStack(spacing: 8) {
                        ForEach(groups) { group in
                            let isSelected = group.id == selectedID

                            Button {
                                select(group.id)
                            } label: {
                                Text(verbatim: group.name)
                                    .font(.subheadline.weight(isSelected ? .semibold : .medium))
                                    .foregroundStyle(isSelected ? Color.white : Color.primary)
                                    .lineLimit(1)
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 7)
                                    .contentShape(Capsule())
                                    .glassEffect(
                                        isSelected ? .regular.tint(.accentColor).interactive() : .regular.interactive(),
                                        in: .capsule
                                    )
                            }
                            .buttonStyle(.plain)
                            .id(group.id)
                            .accessibilityAddTraits(isSelected ? .isSelected : [])
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                }
                // 只让标签的颜色渐变，下面换节点网格不跟着动画
                .animation(reduceMotion ? nil : .smooth(duration: 0.25), value: selectedID)
            }
            .scrollIndicators(.hidden)
            // 纵向的边缘效果归节点的滚动视图，标签不要
            .scrollEdgeEffectHidden(true, for: [.top, .bottom])
            .onChange(of: selectedID) { _, newID in
                guard let newID else { return }
                withAnimation(reduceMotion ? nil : .default) {
                    proxy.scrollTo(newID, anchor: .center)
                }
            }
        }
    }
}

struct PolicyLatencyTestButton: View {
    let group: PolicyGroup
    let test: (ProbeTarget) -> Void

    var body: some View {
        Button { test(group.probe) } label: {
            Group {
                if group.isTesting {
                    ProgressView()
                        .controlSize(.small)
                } else {
                    Image(systemName: "bolt")
                        .font(.body.weight(.medium))
                }
            }
            .frame(minWidth: 28, minHeight: 28)
        }
        .buttonStyle(.borderless)
        // 测着时再点不会重复测（TunnelController 去重），不用 disabled：转圈不该变灰
        .accessibilityLabel(group.isTesting ? "正在测速" : "测速")
    }
}

/// 分组名首字的圆角色块，颜色由名字决定。
struct PolicyGroupIcon: View {
    let name: String
    @ScaledMetric(relativeTo: .body) private var size = 34.0

    private static let palette: [Color] = [.blue, .purple, .pink, .red, .orange, .green, .teal, .cyan, .indigo, .mint, .brown]

    private var initial: String {
        name.first.map { String($0).uppercased() } ?? "?"
    }

    private var color: Color {
        // hashValue 每次启动都不同，用 Unicode 标量算一个稳定的下标
        let sum = name.unicodeScalars.reduce(0) { $0 + Int($1.value) }
        return Self.palette[sum % Self.palette.count]
    }

    var body: some View {
        Text(verbatim: initial)
            .font(.system(size: size * 0.5, weight: .semibold, design: .rounded))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(color.gradient, in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// 策略页的提示（docs/design/app-ipc.md 5.6）。没有提示时什么都不画。首页的提示在警告按钮里（HomeWarnings）。
struct PolicyNoticeList: View {
    let notices: [PolicyNotice]

    var body: some View {
        if !notices.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(notices) { notice in
                    Text(notice.text)
                        .foregroundStyle(notice.tone == .error ? Color.red : Color.orange)
                }
            }
            .font(.footnote)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
