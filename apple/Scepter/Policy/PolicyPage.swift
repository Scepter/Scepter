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
    /// 也列出配置里设置了 ui.hidden 的分组。
    @AppStorage("policyShowHidden") private var showsHiddenGroups = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let policy = vpn.displayedPolicy
        let states = policy?.groups ?? []
        let groups = policy.map {
            PolicyGroup.groups(from: $0.groups, origin: $0.origin, probing: vpn.probing, includeHidden: showsHiddenGroups)
        } ?? []

        NavigationStack {
            Group {
                if groups.isEmpty {
                    emptyView(groupCount: states.count)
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
                if layout == .tabs, let group = selectedTabGroup(groups), let testLatency = probe(group) {
                    ToolbarItem(placement: .primaryAction) {
                        PolicyLatencyTestButton(group: group, test: testLatency)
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

                        // 配置里有隐藏的分组才有这个开关
                        if states.contains(where: \.isHidden) {
                            Section {
                                Toggle("显示隐藏的分组", systemImage: "eye", isOn: $showsHiddenGroups)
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
        // 列出的分组变了（另一个窗口换了配置、显示或隐藏了分组）：让面板、展开、标签的状态跟上
        .onChange(of: groups.map(\.id), initial: true) { _, ids in reconcile(with: ids) }
        // 另一个窗口换了布局：新布局里没有这张卡片
        .onChange(of: layout) {
            presentedGroupID = nil
            dismissingGroupIDs = []
        }
    }

    // MARK: 状态

    /// 只写持续的状态。连接中、断开中、同步中这些过渡状态不写：一闪而过，只会打扰。
    private var subtitle: String {
        vpn.importedWhileRunning ? "新配置下次启动时使用" : ""
    }

    /// `groupCount` 是快照里的分组数，包括隐藏的。
    private func emptyView(groupCount: Int) -> some View {
        VStack(spacing: 0) {
            // 有快照（只是没有分组）时，提示照常显示在上面；没同步上时给个重试（这里没有可以下拉的列表）
            if vpn.policy != nil {
                errorText
                    .padding(.horizontal, 20)
                    .padding(.top, 8)
                if vpn.syncFailure != nil {
                    Button("重试") { Task { await vpn.refresh() } }
                        .padding(.top, 4)
                }
            }
            emptyContent(groupCount: groupCount)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemGroupedBackground))
    }

    /// 手上什么都没有时才整页显示读取失败；有快照、分组都隐藏了时显示"分组都已隐藏"，没有分组时显示"没有分组"。
    @ViewBuilder
    private func emptyContent(groupCount: Int) -> some View {
        Group {
            if vpn.policy == nil, let error = vpn.syncFailure {
                ContentUnavailableView {
                    Label("读取分组失败", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(error)
                } actions: {
                    Button("重试") { Task { await vpn.refresh() } }
                }
            } else if groupCount > 0 {
                // 快照里有分组，只是都设置了 ui.hidden。放在「尚未导入配置」前面：
                // 回到前台时配置一时读不出来（config 是 nil）、预览保留旧快照，不能说成没导入
                ContentUnavailableView {
                    Label("分组都已隐藏", systemImage: "eye.slash")
                } description: {
                    Text("配置里的 \(groupCount) 个分组都设置了隐藏")
                } actions: {
                    Button("显示隐藏的分组") { showsHiddenGroups = true }
                }
            } else if vpn.config == nil && (vpn.policy.map { !$0.origin.isLive } ?? vpn.confirmedOffline) {
                // 显示的是预览，或者还没有快照但确认没在运行：运行中的隧道可能用着已经不在磁盘上的配置，分组马上就到
                ContentUnavailableView("尚未导入配置", systemImage: "doc", description: Text("在「设置」里导入配置文件"))
            } else if vpn.policy == nil {
                // 还没读到：什么都不显示，读到了直接出内容（不先闪「没有分组」或转圈）
                Color.clear
            } else {
                ContentUnavailableView("没有分组", systemImage: "arrow.triangle.branch", description: Text("配置里没有分组"))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// 分组的提示（切换失败、没保存、没同步上……，docs/design/app-ipc.md 5.6），放在内容最上面。
    private var notices: [PolicyNotice] { vpn.policyNotices(.groups) }

    private var errorText: some View {
        PolicyNoticeList(notices: notices)
    }

    // MARK: 列表

    /// 每个分组一张卡片，样子同系统的分组列表。不用 List：成员的长按菜单在它里面分不开（见 PolicyNodeGrid）。
    private func listView(_ groups: [PolicyGroup]) -> some View {
        ScrollView {
            errorText
                .padding(.horizontal, 20)
                .padding(.top, 8)

            LazyVStack(spacing: 12) {
                ForEach(groups) { group in
                    let isExpanded = expandedGroupIDs.contains(group.id)

                    VStack(spacing: 0) {
                        PolicyGroupRow(
                            group: group,
                            isExpanded: isExpanded,
                            toggle: { toggle(group.id) },
                            testLatency: probe(group)
                        )
                        .padding(.vertical, 13)

                        if isExpanded {
                            PolicyNodeGrid(group: group, select: selection(for: group), testLatency: probe(group))
                                .padding(.bottom, 14)
                                .transition(.opacity)
                        }
                    }
                    .padding(.horizontal, 16)
                    .background(Color(.secondarySystemGroupedBackground))
                    .clipShape(RoundedRectangle(cornerRadius: 26, style: .continuous))
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .background(Color(.systemGroupedBackground))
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
                        PolicyNodeGrid(group: group, select: selection(for: group), testLatency: probe(group))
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

    private func reconcile(with ids: [PolicyGroup.ID]) {
        let listed = Set(ids)
        // 打开的分组不在了：收掉面板，否则页面一直不能点
        if let id = presentedGroupID, !listed.contains(id) { presentedGroupID = nil }
        dismissingGroupIDs.removeAll { !listed.contains($0) }
        expandedGroupIDs.formIntersection(listed)
        cardGrid.frames = cardGrid.frames.filter { listed.contains($0.key) }
        // 标签总是记着一个列出的分组：列表变了（比如显示隐藏的分组）也停在原来那个，不跳到新的第一个
        if !(selectedTabGroupID.map(listed.contains) ?? false) { selectedTabGroupID = ids.first }
    }

    // MARK: 操作

    /// 点节点。带着这一份分组的来源（见 PolicyGroup.origin）；受不受理由 TunnelController 决定。
    private func selection(for group: PolicyGroup) -> (String) -> Void {
        { member in vpn.select(group: group.name, member: member, origin: group.origin) }
    }

    /// 只在隧道运行时能测速（App 自己不拨号），不能时是 nil，不显示测速按钮。
    private func probe(_ group: PolicyGroup) -> ((ProbeTarget) -> Void)? {
        // 跟着显示的是不是运行中的分组走，不跟同步状态：校准时按钮不消失，点了排队
        guard group.origin.isLive else { return nil }
        return { vpn.probe($0, origin: group.origin) }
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
