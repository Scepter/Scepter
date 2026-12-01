import SwiftUI

/// 首页的一条警告。首页的模块下面不放提示，警告都收在导航栏的警告按钮里；以后别的警告也加在 `collect` 里。
struct HomeWarning: Identifiable {
    let id: AnyHashable
    let text: String
    let isError: Bool

    /// 首页要显示的所有警告：出站模式的提示（切换失败、没保存、没同步上、模式文件坏了，见 docs/design/app-ipc.md 5.6）、
    /// 流量读失败、读系统的 VPN 配置失败、最近断开的原因。
    @MainActor
    static func collect(vpn: TunnelController, traffic: TrafficFeed) -> [HomeWarning] {
        var warnings = vpn.policyNotices(.mode).map {
            HomeWarning(id: $0.id, text: $0.text, isError: $0.tone == .error)
        }
        if let error = vpn.profileError {
            warnings.append(HomeWarning(id: "profile", text: "读取 VPN 配置失败：\(error)", isError: true))
        }
        if let error = vpn.disconnectError {
            warnings.append(HomeWarning(id: "disconnect", text: "最近断开原因：\(error)", isError: false))
        }
        if let error = traffic.error {
            warnings.append(HomeWarning(id: "traffic", text: "读取流量失败：\(error)", isError: false))
        }
        return warnings
    }
}

/// 导航栏上的橙色警告按钮，有警告时才出现。
struct HomeWarningButton: View {
    let count: Int
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
        .accessibilityLabel("\(count) 条警告")
    }
}

/// 点警告按钮打开的列表。打开期间警告都处理掉了就说一声，不自己关掉（免得一闪就没了）。
struct HomeWarningsSheet: View {
    let warnings: [HomeWarning]
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Group {
                if warnings.isEmpty {
                    ContentUnavailableView("没有警告", systemImage: "checkmark.circle")
                } else {
                    List(warnings) { warning in
                        Label {
                            Text(warning.text)
                                .textSelection(.enabled)
                        } icon: {
                            Image(systemName: warning.isError ? "xmark.octagon.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(warning.isError ? Color.red : Color.orange)
                        }
                    }
                }
            }
            .navigationTitle("警告")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}
