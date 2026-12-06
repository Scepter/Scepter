import SwiftUI
import UIKit

/// 系统标签栏：几个 SwiftUI 页面，加右边单独的开始按钮。
///
/// 用 UIKit 的标签栏控制器而不是 SwiftUI 的 TabView：开始按钮是动作不是页面，要在切换发生之前否决
/// （`tabBarController(_:shouldSelectTab:)`）。TabView 没有这个时机，只能切过去再切回来，中间会闪出空白页。
struct TunnelTabBar: UIViewControllerRepresentable {
    struct Page {
        let title: String
        let symbol: String
        let content: AnyView
    }

    /// 只在创建时用：页面自己观察数据，不需要重建。
    let pages: [Page]
    let toggle: TunnelToggle
    let onToggle: (TunnelToggle) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIViewController(context: Context) -> UITabBarController {
        let controller = UITabBarController()
        let tabs = pages.enumerated().map { index, page in
            UITab(title: page.title, image: UIImage(systemName: page.symbol), identifier: "page.\(index)") { _ in
                UIHostingController(rootView: page.content)
            }
        }
        let toggleTab = Self.makeToggleTab()
        // 拖着东西悬停在上面不能触发开始、停止
        toggleTab.isSpringLoaded = false
        controller.tabs = tabs + [toggleTab]
        if #available(iOS 27, *) { controller.prominentTabIdentifier = toggleTab.identifier }
        controller.delegate = context.coordinator
        context.coordinator.toggleTab = toggleTab
        apply(to: toggleTab)
        return controller
    }

    func updateUIViewController(_ controller: UITabBarController, context: Context) {
        // 只在样子变了时重画（只有动作变了不用）
        let old = context.coordinator.parent.toggle
        let changed = old.isOn != toggle.isOn || old.isAvailable != toggle.isAvailable
        context.coordinator.parent = self
        if changed, let toggleTab = context.coordinator.toggleTab { apply(to: toggleTab) }
    }

    private func apply(to tab: UITab) {
        tab.title = toggle.title
        // 开着时是绿色的电源（原样绘制，不跟着标签栏的颜色走）
        let power = UIImage(systemName: "power")
        tab.image = toggle.isOn ? power?.withTintColor(.systemGreen, renderingMode: .alwaysOriginal) : power
        tab.isEnabled = toggle.isAvailable
    }

    /// iOS 27 起任何一个标签都可以单独放在右边（`prominentTabIdentifier`）；iOS 26 只有搜索标签在那个位置。
    /// 它永远不会被选中，页面用不到。
    private static func makeToggleTab() -> UITab {
        let unused: (UITab) -> UIViewController = { _ in UIViewController() }
        if #available(iOS 27, *) {
            return UITab(title: "", image: nil, identifier: "toggle", viewControllerProvider: unused)
        }
        return UISearchTab(viewControllerProvider: unused)
    }

    final class Coordinator: NSObject, UITabBarControllerDelegate {
        var parent: TunnelTabBar
        var toggleTab: UITab?

        init(_ parent: TunnelTabBar) {
            self.parent = parent
        }

        /// 开始按钮：执行动作，不切过去。
        func tabBarController(_ tabBarController: UITabBarController, shouldSelectTab tab: UITab) -> Bool {
            guard tab === toggleTab else { return true }
            parent.onToggle(parent.toggle)
            return false
        }
    }
}
