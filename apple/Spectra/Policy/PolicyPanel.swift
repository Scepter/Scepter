import SwiftUI
import simd

/// 卡片在全局坐标里的位置，和关闭的面板落回去的视图。普通的引用类型：滚动时更新它不会重绘页面。
final class PolicyCardGrid {
    var frames: [PolicyGroup.ID: CGRect] = [:]
    weak var returnHost: UIView?
}

/// 在所有卡片之上、滚动视图之内、系统导航栏之下的一层，关闭的面板落在这里，跟着网格滚动。
struct PolicyCardReturnHost: UIViewRepresentable {
    let grid: PolicyCardGrid

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.isUserInteractionEnabled = false
        grid.returnHost = view
        return view
    }

    func updateUIView(_ view: UIView, context: Context) {}
}

enum PolicyHeaderElement: Hashable {
    case cardIcon, cardTitles, panelIcon, panelTitles
}

struct PolicyHeaderAnchors: PreferenceKey {
    static var defaultValue: [PolicyHeaderElement: Anchor<CGRect>] { [:] }

    static func reduce(value: inout [PolicyHeaderElement: Anchor<CGRect>], nextValue: () -> [PolicyHeaderElement: Anchor<CGRect>]) {
        value.merge(nextValue(), uniquingKeysWith: { _, new in new })
    }
}

extension View {
    /// 占住标题的位置，由共享的覆盖层来画。
    @ViewBuilder
    func policyHeaderPlaceholder(_ element: PolicyHeaderElement?) -> some View {
        if let element {
            hidden().anchorPreference(key: PolicyHeaderAnchors.self, value: .bounds) { [element: $0] }
        } else {
            self
        }
    }
}

/// 面板和来源卡片各自按自己的尺寸布局。圆角裁剪逐渐露出面板，四个角带着底色和共享的标题在两个矩形之间移动。
struct PolicyCardPresentation: View {
    let group: PolicyGroup
    let isCompact: Bool
    let source: CGRect
    let target: CGRect
    let grid: PolicyCardGrid
    let usesGlass: Bool
    /// 不能测速时为 nil，不显示测速按钮。
    let testLatency: (() -> Void)?
    let select: ((String) -> Void)?
    /// 开始关闭时调用：弹簧还没停，页面就可以再点了。
    let dismissBegan: () -> Void
    /// 弹簧完全停下、可以移除面板时调用。
    let close: () -> Void

    @State private var phase = CornerFlight.Phase.card
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var animation: Animation? {
        reduceMotion ? nil : .spring(CornerFlight.fade)
    }

    var body: some View {
        ZStack(alignment: .topLeading) {
            Color.black.opacity(phase == .expanded ? 0.3 : 0)
                .ignoresSafeArea()
                .onTapGesture(perform: dismiss)
                // 关闭中把点击放给页面，不丢在弹簧的尾巴上
                .allowsHitTesting(phase != .closing)
                .accessibilityHidden(true)

            CornerFlightPanel(
                flight: CornerFlight(source: source, target: target, phase: phase, reduceMotion: reduceMotion, usesGlass: usesGlass),
                grid: grid, groupID: group.id,
                didClose: close
            ) {
                PolicyPanelContents(
                    group: group, isCompact: isCompact, cardSize: source.size,
                    phase: $phase, animation: animation, testLatency: testLatency, select: select
                )
            }
            .frame(width: target.width, height: target.height)
            .position(x: target.midX, y: target.midY)
            .allowsHitTesting(phase == .expanded)
            .accessibilityElement(children: .contain)
            .accessibilityAddTraits(.isModal)
            .accessibilityAction(.escape, dismiss)
        }
    }

    private func dismiss() {
        guard phase == .expanded else { return }
        dismissBegan()
        withAnimation(animation) { phase = .closing }
    }
}

/// 在托管的 SwiftUI 层级里观察过渡，两处副标题的淡入淡出共用同一个事务。
private struct PolicyPanelContents: View {
    let group: PolicyGroup
    let isCompact: Bool
    let cardSize: CGSize
    @Binding var phase: CornerFlight.Phase
    let animation: Animation?
    let testLatency: (() -> Void)?
    let select: ((String) -> Void)?

    private var isExpanded: Bool { phase == .expanded }
    @State private var isScrolledUnderHeader = false
    @State private var scrollPosition = ScrollPosition(edge: .top)
    @State private var hasPlacedCurrentNode = false
    private var titleFade: Animation? { isCompact ? animation : animation?.speed(1.12) }

    var body: some View {
        ScrollView {
            PolicyNodeGrid(group: group, select: select)
                .padding(.horizontal, PanelScrollMetrics.margin)
                .padding(.bottom, PanelScrollMetrics.margin)
                .opacity(isExpanded ? 1 : 0)
        }
        .scrollPosition($scrollPosition)
        // 节点滚到标题下面时逐渐模糊，和导航栏一样
        .safeAreaBar(edge: .top, spacing: 0) { panelHeader }
        .scrollEdgeEffectStyle(.soft, for: .top)
        // 没滚动时不模糊第一行；关闭时也不要，节点只是淡出
        .scrollEdgeEffectHidden(!(isExpanded && isScrolledUnderHeader), for: .top)
        .onScrollGeometryChange(for: Bool.self) { geometry in
            geometry.contentOffset.y + geometry.contentInsets.top > 0.5
        } action: { _, isScrolled in
            isScrolledUnderHeader = isScrolled
        }
        // 托管的面板先按零尺寸布局，这时任何偏移都会被夹到顶部。等视口有了真实尺寸再把当前节点放到中间，
        // 那时网格还是透明的
        .onScrollGeometryChange(for: PanelScrollMetrics.self) { geometry in
            PanelScrollMetrics(geometry)
        } action: { _, metrics in
            guard !hasPlacedCurrentNode, let offset = metrics.rowAlignedOffset(centering: currentNodeIndex, of: group.nodes.count) else { return }
            hasPlacedCurrentNode = true
            if offset > 0 {
                scrollPosition.scrollTo(y: offset)
            }
        }
        // 卡片复制品比标题栏高。把它和移动中的图标、标题画在整个滚动视图上面，不被边缘模糊盖住
        .overlay(alignment: .topLeading) { cardReplica }
        .overlayPreferenceValue(PolicyHeaderAnchors.self) { anchors in
            sharedHeader(anchors: anchors)
        }
        .animation(animation, value: isExpanded)
        .onAppear {
            guard phase == .card else { return }
            withAnimation(animation) { phase = .expanded }
        }
    }

    private var panelHeader: some View {
        HStack(spacing: 12) {
            PolicyGroupIcon(name: group.name)
                .policyHeaderPlaceholder(.panelIcon)

            PolicyGroupTitles(name: group.name, subtitle: group.type.title)
                .policyHeaderPlaceholder(isCompact ? .panelTitles : nil)
                .animation(titleFade) { $0.opacity(isExpanded ? 1 : 0) }

            Spacer(minLength: 8)
            if let testLatency {
                PolicyLatencyTestButton(isTesting: group.isTesting, action: testLatency)
                    .opacity(isExpanded ? 1 : 0)
            }
        }
        .padding(16)
    }

    private var currentNodeIndex: Int? {
        guard let currentID = group.currentNode?.id else { return nil }
        return group.nodes.firstIndex { $0.id == currentID }
    }

    private var cardReplica: some View {
        PolicyGroupCard(group: group, isCompact: isCompact, isTransitionSource: true)
            .frame(width: cardSize.width, height: cardSize.height, alignment: .topLeading)
            .opacity(isExpanded ? 0 : 1)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }

    private func sharedHeader(anchors: [PolicyHeaderElement: Anchor<CGRect>]) -> some View {
        GeometryReader { geometry in
            if let iconAnchor = anchors[isExpanded ? .panelIcon : .cardIcon] {
                let icon = geometry[iconAnchor]

                PolicyGroupIcon(name: group.name)
                    .position(x: icon.midX, y: icon.midY)
            }

            // 小卡片的标题跟着图标移动；普通卡片的标题在原地淡出
            let followsPanel = isCompact && isExpanded
            if let titlesAnchor = anchors[followsPanel ? .panelTitles : .cardTitles] {
                let titles = geometry[titlesAnchor]

                PolicyGroupTitles(
                    name: group.name,
                    subtitle: followsPanel ? group.type.title : (group.currentNode?.name ?? group.type.title)
                )
                .frame(width: titles.width, height: titles.height, alignment: .leading)
                .position(x: titles.midX, y: titles.midY)
                .animation(titleFade) { $0.opacity(isCompact || !isExpanded ? 1 : 0) }
                .accessibilityElement(children: .combine)
                .accessibilityHidden(!isCompact)
                .accessibilitySortPriority(1)
            }
        }
        .animation(animation, value: isExpanded)
        .allowsHitTesting(false)
    }
}

/// 打开面板时定位到当前节点要用的滚动几何。
private struct PanelScrollMetrics: Equatable {
    /// 面板里网格左右和下面的边距。
    static let margin: CGFloat = 16

    let viewport: CGSize
    let contentHeight: CGFloat

    init(_ geometry: ScrollGeometry) {
        viewport = CGSize(
            width: geometry.containerSize.width,
            height: geometry.containerSize.height - geometry.contentInsets.top - geometry.contentInsets.bottom
        )
        contentHeight = geometry.contentSize.height
    }

    /// 让节点所在的行尽量居中的偏移。按整行对齐，标题下面不会压着半行。布局好之前是 nil。
    func rowAlignedOffset(centering index: Int?, of count: Int) -> CGFloat? {
        guard viewport.width > 0, viewport.height > 0, contentHeight > 0, count > 0 else { return nil }
        guard let index else { return 0 }
        let spacing = PolicyNodeGrid.spacing
        let columns = max(1, Int((viewport.width - 2 * Self.margin + spacing) / (PolicyNodeGrid.minimumColumnWidth + spacing)))
        let rows = (count + columns - 1) / columns
        // 内容是若干行卡片加行间距，再加下边距
        let pitch = (contentHeight - Self.margin + spacing) / CGFloat(rows)
        guard pitch > 0 else { return nil }
        let centered = CGFloat(index / columns - Int(viewport.height / pitch) / 2) * pitch
        // 靠近两头的行到不了中间，停在顶部或底部
        return min(max(0, centered), max(0, contentHeight - viewport.height))
    }
}

/// 固定尺寸的 SwiftUI 面板，放在一个移动的圆角视口里。Core Animation 一起插值视口的尺寸、透视和阴影，
/// 节点网格照常更新。
private struct CornerFlightPanel<Content: View>: UIViewRepresentable {
    let flight: CornerFlight
    let grid: PolicyCardGrid
    let groupID: PolicyGroup.ID
    let didClose: () -> Void
    @ViewBuilder var content: Content

    private var configuration: UIHostingConfiguration<Content, EmptyView> {
        UIHostingConfiguration { content }.margins(.all, 0)
    }

    func makeUIView(context: Context) -> CornerFlightView {
        CornerFlightView(content: configuration.makeContentView())
    }

    func updateUIView(_ view: CornerFlightView, context: Context) {
        view.content.configuration = configuration
        view.update(flight, grid: grid, groupID: groupID, didClose: didClose)
    }

    static func dismantleUIView(_ view: CornerFlightView, coordinator: ()) {
        view.removeSurface()
    }
}

private final class CornerFlightView: UIView {
    let content: UIView & UIContentView
    private let surface = UIView()
    private let clip = UIView()
    /// 内容后面面板大小的玻璃，视口变大时逐渐露出来。
    private let glass = UIVisualEffectView(effect: nil)
    private var isGlass = false
    private var flight: CornerFlight?

    init(content: UIView & UIContentView) {
        self.content = content
        super.init(frame: .zero)
        for view in [surface, clip] {
            view.layer.anchorPoint = .zero
            view.layer.cornerCurve = .continuous
            view.layer.cornerRadius = PolicyGroupCard.cornerRadius
        }
        surface.backgroundColor = Self.cardFill
        glass.cornerConfiguration = .corners(radius: .fixed(PolicyGroupCard.cornerRadius))
        surface.layer.shadowRadius = 30
        surface.layer.shadowOffset = CGSize(width: 0, height: 12)
        clip.clipsToBounds = true
        clip.autoresizesSubviews = false
        addSubview(surface)
        surface.addSubview(clip)
        clip.addSubview(glass)
        clip.addSubview(content)
    }

    private static let cardFill = UIColor.secondarySystemGroupedBackground

    required init?(coder: NSCoder) { nil }

    func removeSurface() {
        surface.removeFromSuperview()
    }

    func update(_ requested: CornerFlight, grid: PolicyCardGrid, groupID: PolicyGroup.ID, didClose: @escaping () -> Void) {
        // 滚动时移动的是落点视图本身。按新的屏幕坐标重启弹簧会推迟落地和交还给真卡片
        guard flight?.phase != .closing, flight != requested else { return }
        var next = requested
        let animate = !next.reduceMotion && next.phase != .card &&
            (flight?.phase != next.phase || surface.layer.animation(forKey: "flight") != nil)
        let layer = surface.layer.presentation() ?? surface.layer
        let start = layer.bounds.isEmpty
            ? CornerFlight.Frame.rectangle(next.card)
            : CornerFlight.Frame(size: layer.bounds.size, transform: layer.transform)
        let startOpacity = layer.shadowOpacity
        let endOpacity: Float = next.phase == .expanded ? 0.18 : 0

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        if next.phase == .closing {
            if let host = grid.returnHost, let frame = grid.frames[groupID], let window, host.window === window {
                let panelOrigin = convert(CGPoint.zero, to: host)
                let slot = host.convert(frame, from: nil)
                host.addSubview(surface)
                surface.layer.position = panelOrigin
                next.card = slot.offsetBy(dx: -panelOrigin.x, dy: -panelOrigin.y)
            }
            CATransaction.setCompletionBlock { [weak self] in
                guard self?.flight?.phase == .closing else { return }
                didClose()
            }
        }
        flight = next
        let end = CornerFlight.Frame.rectangle(next.destination)
        content.frame = next.panelBounds
        glass.frame = next.panelBounds
        surface.layer.bounds.size = end.size
        surface.layer.transform = end.transform
        surface.layer.shadowPath = end.shadowPath
        surface.layer.shadowOpacity = endOpacity
        clip.layer.bounds.size = end.size

        if animate {
            let frames = next.frames(from: start, to: end)
            let bounds = keyframes("bounds.size", values: frames.map(\.size))
            let fade = CornerFlight.fade
            let opacity = CASpringAnimation(perceptualDuration: fade.duration, bounce: fade.bounce)
            opacity.keyPath = "shadowOpacity"
            opacity.fromValue = startOpacity
            opacity.toValue = endOpacity
            opacity.duration = opacity.settlingDuration

            let group = CAAnimationGroup()
            group.animations = [
                bounds, opacity,
                keyframes("transform", values: frames.map(\.transform)),
                keyframes("shadowPath", values: frames.map(\.shadowPath)),
            ]
            group.duration = CornerFlight.totalDuration
            // 投影的底色和单独动画的裁剪用同样的刷新率（ProMotion）
            let frameRate = CAFrameRateRange(minimum: 80, maximum: 120, preferred: 120)
            group.preferredFrameRateRange = frameRate
            bounds.preferredFrameRateRange = frameRate
            surface.layer.add(group, forKey: "flight")
            clip.layer.add(bounds, forKey: "reveal")
        } else {
            surface.layer.removeAnimation(forKey: "flight")
            clip.layer.removeAnimation(forKey: "reveal")
        }
        CATransaction.commit()

        // 不只在换阶段时：另一个窗口改了玻璃开关，展开着的面板也要跟着变（setGlass 自己去重）
        setGlass(next.usesGlass && next.phase == .expanded, animated: animate)
    }

    /// 飞出时卡片的实色底溶解成玻璃，落地前变回来。
    private func setGlass(_ isOn: Bool, animated: Bool) {
        guard isOn != isGlass else { return }
        isGlass = isOn
        let apply = { [glass, surface] in
            glass.effect = isOn ? UIGlassEffect(style: .regular) : nil
            surface.backgroundColor = isOn ? Self.cardFill.withAlphaComponent(0) : Self.cardFill
        }
        if animated {
            // 关闭时更快，真卡片接手前已经完全是实色
            UIView.animate(springDuration: isOn ? CornerFlight.fade.duration : 0.25, bounce: 0, animations: apply)
        } else {
            apply()
        }
    }

    private func keyframes(_ keyPath: String, values: [Any]) -> CAKeyframeAnimation {
        let animation = CAKeyframeAnimation(keyPath: keyPath)
        animation.values = values
        animation.duration = CornerFlight.totalDuration
        return animation
    }

    override func point(inside point: CGPoint, with event: UIEvent?) -> Bool {
        let visible = surface.layer.presentation() ?? surface.layer
        let local = visible.convert(point, from: visible.superlayer)
        return visible.bounds.contains(local)
    }
}

private struct CornerFlight: Equatable {
    enum Phase { case card, expanded, closing }
    static let fade = Spring(duration: 0.35, bounce: 0.16)
    private static let fastDuration = 0.28
    private static let durationSpread = 0.12
    private static let bounce = 0.18
    static let totalDuration = Spring(duration: fastDuration + durationSpread, bounce: bounce).settlingDuration

    var card: CGRect
    let panelBounds: CGRect
    let phase: Phase
    let reduceMotion: Bool
    /// 展开的面板溶解成玻璃，还是保持卡片的实色底。
    let usesGlass: Bool

    init(source: CGRect, target: CGRect, phase: Phase, reduceMotion: Bool, usesGlass: Bool) {
        card = source.offsetBy(dx: -target.minX, dy: -target.minY)
        panelBounds = CGRect(origin: .zero, size: target.size)
        self.phase = phase
        self.reduceMotion = reduceMotion
        self.usesGlass = usesGlass
    }

    var destination: CGRect { phase == .expanded || (phase == .card && reduceMotion) ? panelBounds : card }

    struct Frame {
        let size: CGSize
        let transform: CATransform3D

        static func rectangle(_ rect: CGRect) -> Self {
            Self(size: rect.size, transform: CATransform3DMakeTranslation(rect.minX, rect.minY, 0))
        }

        var shadowPath: CGPath {
            RoundedRectangle(cornerRadius: PolicyGroupCard.cornerRadius, style: .continuous)
                .path(in: CGRect(origin: .zero, size: size)).cgPath
        }
    }

    func frames(from start: Frame, to end: Frame) -> [Frame] {
        let cardCorners = card.cornerVectors(), panelCorners = panelBounds.cornerVectors()
        let ends = phase == .closing ? cardCorners : panelCorners
        let distances = SIMD4(zip(cardCorners, panelCorners).map { simd_distance($0, $1) })
        let nearest = distances.min(), farthest = distances.max()
        let span = farthest - nearest
        // 打开时最远的角先到，关闭时最后到
        let difference = phase == .closing ? distances - nearest : farthest - distances
        let weights = span > 1 ? difference / span : .zero
        let springs = weights.indices.map { i in
            Spring(duration: Self.fastDuration + Self.durationSpread * weights[i], bounce: Self.bounce)
        }

        // 飞行中被点击打断时，从 presentation 层的变换取实际的四个角
        let starts = CGRect(origin: .zero, size: start.size).cornerVectors(applying: ProjectionTransform(start.transform))
        let travel = zip(ends, starts).map { $0 - $1 }
        let steps = Int(ceil(Self.totalDuration * 120))
        var quad = starts
        var result = [start]
        result.reserveCapacity(steps + 1)
        for step in 1..<steps {
            let time = Self.totalDuration * Double(step) / Double(steps)
            var totalProgress = 0.0
            for i in springs.indices {
                let progress = springs[i].value(target: 1.0, time: time)
                quad[i] = starts[i] + travel[i] * progress
                totalProgress += progress
            }
            let mean = totalProgress / 4
            let size = CGSize(
                width: start.size.width + (end.size.width - start.size.width) * mean,
                height: start.size.height + (end.size.height - start.size.height) * mean
            )
            result.append(Frame(size: size, transform: CATransform3D(size: size, quad: quad)))
        }
        result.append(end)
        return result
    }
}

private extension CGRect {
    /// 从左上角起顺时针。
    func cornerVectors(applying transform: ProjectionTransform = .init()) -> [SIMD2<Double>] {
        [CGPoint(x: minX, y: minY), CGPoint(x: maxX, y: minY),
         CGPoint(x: maxX, y: maxY), CGPoint(x: minX, y: maxY)].map {
            let point = $0.applying(transform)
            return SIMD2(point.x, point.y)
        }
    }
}

private extension CATransform3D {
    /// Heckbert 的正方形到四边形的映射，按视口缩放。
    init(size: CGSize, quad: [SIMD2<Double>]) {
        guard size.width > 0, size.height > 0 else {
            self = CATransform3DIdentity
            return
        }
        let topLeft = quad[0], topRight = quad[1], bottomRight = quad[2], bottomLeft = quad[3]
        let edges = simd_double2x2(columns: (topRight - bottomRight, bottomLeft - bottomRight))
        let skew = topLeft - topRight + bottomRight - bottomLeft
        let perspective = abs(edges.determinant) > .ulpOfOne ? edges.inverse * skew : .zero
        let xAxis = (topRight * (1 + perspective.x) - topLeft) / size.width
        let yAxis = (bottomLeft * (1 + perspective.y) - topLeft) / size.height
        self.init(
            m11: xAxis.x, m12: xAxis.y, m13: 0, m14: perspective.x / size.width,
            m21: yAxis.x, m22: yAxis.y, m23: 0, m24: perspective.y / size.height,
            m31: 0, m32: 0, m33: 1, m34: 0,
            m41: topLeft.x, m42: topLeft.y, m43: 0, m44: 1
        )
    }
}
