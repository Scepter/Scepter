import NetworkExtension
import SwiftUI

/// 策略页：四种布局显示分组，卡片布局点开是浮动面板（docs/design/policy-ui.md）。
struct PolicyPage: View {
    @ObservedObject var vpn: TunnelController
    @State private var expandedGroupIDs: Set<PolicyGroup.ID> = []
    @State private var presentedGroupID: PolicyGroup.ID?
    /// 还在弹回卡片的面板。它们不再挡住页面，下一次点击马上处理，不用等弹簧的尾巴。
    @State private var dismissingGroupIDs: [PolicyGroup.ID] = []
    @State private var selectedTabGroupID: PolicyGroup.ID?
    @State private var cardGrid = PolicyCardGrid()
    @AppStorage("policyLayout") private var layout: PolicyLayout = .list
    @AppStorage("policyPanelGlass") private var panelUsesGlass = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var groups: [PolicyGroup] {
        guard let policy = vpn.policy else { return [] }
        return PolicyGroup.groups(from: policy.groups, origin: policy.origin, probes: vpn.probes)
    }

    var body: some View {
        let groups = groups

        NavigationStack {
            Group {
                if groups.isEmpty {
                    emptyView
                } else {
                    switch layout {
                    case .list: listView(groups)
                    case .grid: gridView(groups, isCompact: false)
                    case .compactGrid: gridView(groups, isCompact: true)
                    case .tabs: tabsView(groups)
                    }
                }
            }
            // 导航栏下面用渐变模糊，不用系统默认的边缘效果
            .scrollEdgeEffectStyle(.soft, for: .top)
            .refreshable { await vpn.refresh() }
            .navigationTitle("策略")
            .navigationSubtitle(subtitle)
            .toolbar {
                // 放在工具栏：四种布局、没有分组时都有（只有节点的配置也能切换）
                if let policy = vpn.policy, let mode = policy.mode {
                    ToolbarItem(placement: .topBarLeading) {
                        modeMenu(mode, origin: policy.origin)
                    }
                }

                if layout == .tabs, let group = selectedTabGroup(groups), let testLatency = probe(group) {
                    ToolbarItem(placement: .primaryAction) {
                        PolicyLatencyTestButton(isTesting: group.isTesting, action: testLatency)
                    }
                }

                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Picker("显示方式", selection: $layout) {
                            ForEach(PolicyLayout.allCases) { layout in
                                Label(layout.title, systemImage: layout.symbol)
                                    .tag(layout)
                            }
                        }

                        // 只有卡片布局会打开浮动面板
                        if layout == .grid || layout == .compactGrid {
                            Section {
                                Toggle("液态玻璃面板", systemImage: "circle.lefthalf.filled", isOn: $panelUsesGlass)
                            }
                        }
                    } label: {
                        Label("显示方式", systemImage: "ellipsis")
                    }
                }
            }
        }
        .overlayPreferenceValue(PolicyTabBarBounds.self) { anchor in
            if layout == .tabs, !groups.isEmpty, let anchor {
                GeometryReader { geometry in
                    let bounds = geometry[anchor]

                    // 画在导航栏的模糊和滚动边缘效果上面
                    groupTabBar(groups)
                        .frame(width: bounds.width, height: bounds.height)
                        .position(x: bounds.midX, y: bounds.midY)
                        .accessibilitySortPriority(1)
                }
            }
        }
        .allowsHitTesting(presentedGroupID == nil)
        .accessibilityHidden(presentedGroupID != nil)
        .overlay { presentedPanel(groups) }
        // 打开的分组不在了（另一个窗口换了配置）：收掉面板，否则页面一直不能点；顺便丢掉不在了的分组的状态
        .onChange(of: groups.map(\.id)) { _, ids in closePanels(keeping: ids) }
        // 另一个窗口换了布局：新布局里没有这张卡片
        .onChange(of: layout) {
            presentedGroupID = nil
            dismissingGroupIDs = []
        }
    }

    // MARK: 出站模式

    /// 规则 / 全局 / 直连（docs/design/mode.md）。全局、直连下面写实际交给谁。
    private func modeMenu(_ state: ModeState, origin: PolicySnapshot.Origin) -> some View {
        let selection = Binding(
            get: { state.mode },
            set: { vpn.setMode($0, origin: origin) }
        )
        return Menu {
            Picker("出站模式", selection: selection) {
                ForEach(OutboundMode.allCases, id: \.self) { mode in
                    Label {
                        Text(mode.title)
                        if let target = state.target(mode) { Text(target) }
                    } icon: {
                        Image(systemName: mode.symbol)
                    }
                    .tag(mode)
                }
            }
        } label: {
            Label(state.mode.title, systemImage: state.mode.symbol)
                .labelStyle(.titleAndIcon)
        }
        .disabled(!vpn.canSelect)
        .accessibilityLabel("出站模式：\(state.mode.title)")
    }

    // MARK: 状态

    /// 没连接、连好了都不写；连接中、断开中等过渡状态写出状态（这时分组只读）；
    /// 连上了还显示着预览（或者反过来）、正在同步时写"正在同步"。同一来源的后台校准不写，免得回前台就闪一下。
    private var subtitle: String {
        if vpn.importedWhileRunning { return "新配置下次启动时使用" }
        if !vpn.offline && vpn.status != .connected { return vpn.status.displayName }
        if vpn.syncingOtherSource { return "正在同步" }
        return ""
    }

    private var emptyView: some View {
        VStack(spacing: 0) {
            // 有快照（只是没有分组）时，提示照常显示在上面；没同步上时给个重试（这里没有可以下拉的列表）
            if vpn.policy != nil {
                errorText
                    .padding(.horizontal, 20)
                    .padding(.top, 8)
                if case .failed = vpn.sync {
                    Button("重试") { Task { await vpn.refresh() } }
                        .padding(.top, 4)
                }
            }
            emptyContent
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemGroupedBackground))
    }

    /// 手上什么都没有时才整页显示读取失败；有快照、只是没有分组时显示"没有分组"。
    @ViewBuilder
    private var emptyContent: some View {
        Group {
            if vpn.policy == nil, case .failed(let error) = vpn.sync {
                ContentUnavailableView {
                    Label("读取分组失败", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(error)
                } actions: {
                    Button("重试") { Task { await vpn.refresh() } }
                }
            } else if vpn.policy == nil && vpn.sync == .syncing {
                ProgressView()
            } else if vpn.config == nil && vpn.policy?.origin.isLive != true {
                ContentUnavailableView("尚未导入配置", systemImage: "doc", description: Text("在「隧道」里导入配置文件"))
            } else {
                ContentUnavailableView("没有分组", systemImage: "arrow.triangle.branch", description: Text("配置里没有分组"))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// 有分组时的提示（操作失败、没保存、没同步上……，docs/design/app-ipc.md 5.6），放在内容最上面。
    @ViewBuilder
    private var errorText: some View {
        let notices = vpn.policyNotices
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

    // MARK: 列表

    private func listView(_ groups: [PolicyGroup]) -> some View {
        List {
            if !vpn.policyNotices.isEmpty {
                Section { errorText }
            }

            ForEach(groups) { group in
                let isExpanded = expandedGroupIDs.contains(group.id)

                // 每个分组一个 section，各自是一张卡片
                Section {
                    PolicyGroupRow(
                        group: group,
                        isExpanded: isExpanded,
                        toggle: { toggle(group.id) },
                        testLatency: probe(group)
                    )
                    .listRowSeparator(.hidden)
                    .listRowInsets(EdgeInsets(top: 13, leading: 16, bottom: 13, trailing: 16))

                    if isExpanded {
                        PolicyNodeGrid(group: group, select: selection(for: group))
                            .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 14, trailing: 16))
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(12)
    }

    private func toggle(_ groupID: PolicyGroup.ID) {
        withAnimation(reduceMotion ? nil : .snappy(duration: 0.25)) {
            expandedGroupIDs.formSymmetricDifference([groupID])
        }
    }

    // MARK: 卡片

    private func gridView(_ groups: [PolicyGroup], isCompact: Bool) -> some View {
        ScrollView {
            errorText
                .padding(.horizontal, 20)
                .padding(.top, 8)

            LazyVGrid(columns: [GridItem(.adaptive(minimum: 160), spacing: 12)], spacing: 12) {
                ForEach(groups) { group in
                    Button {
                        present(group.id)
                    } label: {
                        PolicyGroupCard(group: group, isCompact: isCompact)
                    }
                    .buttonStyle(.plain)
                    .opacity(presentedGroupID == group.id || dismissingGroupIDs.contains(group.id) ? 0 : 1)
                    .onGeometryChange(for: CGRect.self) { $0.frame(in: .global) } action: { frame in
                        cardGrid.frames[group.id] = frame
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .overlay {
                PolicyCardReturnHost(grid: cardGrid)
                    .allowsHitTesting(false)
                    .accessibilityHidden(true)
            }
        }
        .scrollDisabled(presentedGroupID != nil)
        .background(Color(.systemGroupedBackground))
    }

    // MARK: 标签

    private func selectedTabGroup(_ groups: [PolicyGroup]) -> PolicyGroup? {
        groups.first { $0.id == selectedTabGroupID } ?? groups.first
    }

    private func groupTabBar(_ groups: [PolicyGroup]) -> some View {
        PolicyGroupTabBar(groups: groups, selectedID: selectedTabGroup(groups)?.id) { groupID in
            selectedTabGroupID = groupID
        }
    }

    private func tabsView(_ groups: [PolicyGroup]) -> some View {
        let group = selectedTabGroup(groups)

        // 滚动容器保持不变，换标签时导航标题不会被重置
        return ScrollView {
            LazyVStack(spacing: 0, pinnedViews: [.sectionHeaders]) {
                Section {
                    errorText
                        .padding(.horizontal, 20)
                        .padding(.top, 8)

                    if let group {
                        PolicyNodeGrid(group: group, select: selection(for: group))
                            .padding(.horizontal, 16)
                            .padding(.vertical, 8)
                    }
                } header: {
                    // 量出大标题下面钉住的那一行，但不画在模糊的滚动层里（真正的标签栏画在页面的覆盖层上）
                    groupTabBar(groups)
                        .hidden()
                        .anchorPreference(key: PolicyTabBarBounds.self, value: .bounds) { $0 }
                }
            }
        }
        .background(Color(.systemGroupedBackground))
    }

    // MARK: 浮动面板

    private func presentedPanel(_ groups: [PolicyGroup]) -> some View {
        GeometryReader { geometry in
            let container = geometry.frame(in: .global)
            let width = min(geometry.size.width - 32, 520)
            let height = min(geometry.size.height * 0.72, 680)
            let target = CGRect(
                x: (geometry.size.width - width) / 2,
                y: (geometry.size.height - height) / 2,
                width: width,
                height: height
            )

            // 正在关闭的面板留在打开的面板下面，直到弹簧停下
            let panelIDs = dismissingGroupIDs + (presentedGroupID.map { [$0] } ?? [])

            ZStack(alignment: .topLeading) {
                ForEach(panelIDs, id: \.self) { groupID in
                    if let group = groups.first(where: { $0.id == groupID }) {
                        let source = cardGrid.frames[groupID]
                            .map { $0.offsetBy(dx: -container.minX, dy: -container.minY) }
                            ?? target.insetBy(dx: width * 0.3, dy: height * 0.3)

                        PolicyCardPresentation(
                            group: group,
                            isCompact: layout == .compactGrid,
                            source: source,
                            target: target,
                            grid: cardGrid,
                            usesGlass: panelUsesGlass,
                            testLatency: probe(group),
                            select: selection(for: group),
                            dismissBegan: { dismissBegan(groupID) },
                            close: { dismissingGroupIDs.removeAll { $0 == groupID } }
                        )
                        .transition(.identity)
                    }
                }
            }
        }
    }

    private func present(_ groupID: PolicyGroup.ID) {
        // 这张卡片自己的面板还在弹回来，等它落地
        guard presentedGroupID == nil, !dismissingGroupIDs.contains(groupID) else { return }
        presentedGroupID = groupID
    }

    /// 一开始关闭就把页面交还，面板自己把弹簧走完。
    private func dismissBegan(_ groupID: PolicyGroup.ID) {
        guard presentedGroupID == groupID else { return }
        presentedGroupID = nil
        if !reduceMotion { dismissingGroupIDs.append(groupID) }
    }

    private func closePanels(keeping ids: [PolicyGroup.ID]) {
        if let id = presentedGroupID, !ids.contains(id) { presentedGroupID = nil }
        dismissingGroupIDs.removeAll { !ids.contains($0) }
        expandedGroupIDs.formIntersection(ids)
        cardGrid.frames = cardGrid.frames.filter { ids.contains($0.key) }
    }

    // MARK: 操作

    /// 不能切换时是 nil，节点不能点。带着这一份分组的来源（见 PolicyGroup.origin）。
    private func selection(for group: PolicyGroup) -> ((String) -> Void)? {
        guard vpn.canSelect else { return nil }
        return { member in vpn.select(group: group.name, member: member, origin: group.origin) }
    }

    /// 只在隧道运行时能测速（App 自己不拨号），不能时是 nil，不显示测速按钮。
    private func probe(_ group: PolicyGroup) -> (() -> Void)? {
        guard vpn.canProbe else { return nil }
        return { vpn.probe(group: group.name, origin: group.origin) }
    }
}

enum PolicyLayout: String, CaseIterable, Identifiable {
    case list
    case grid
    case compactGrid
    case tabs

    var id: String { rawValue }

    var title: String {
        switch self {
        case .list: "列表"
        case .grid: "卡片"
        case .compactGrid: "小卡片"
        case .tabs: "标签"
        }
    }

    var symbol: String {
        switch self {
        case .list: "list.bullet"
        case .grid: "square.grid.2x2"
        case .compactGrid: "square.grid.3x3"
        case .tabs: "rectangle.topthird.inset.filled"
        }
    }
}

private struct PolicyTabBarBounds: PreferenceKey {
    static var defaultValue: Anchor<CGRect>? { nil }

    static func reduce(value: inout Anchor<CGRect>?, nextValue: () -> Anchor<CGRect>?) {
        value = nextValue() ?? value
    }
}
