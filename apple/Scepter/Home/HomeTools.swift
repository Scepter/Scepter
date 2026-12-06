import SwiftUI

/// 首页的工具。都还没有实现，点进去是「开发中」。
enum HomeTool: CaseIterable, Hashable {
    case mitm, capture, rules, plugins

    var title: String {
        switch self {
        case .mitm: "MitM"
        case .capture: "抓包"
        case .rules: "规则"
        case .plugins: "插件"
        }
    }

    var symbol: String {
        switch self {
        case .mitm: "lock.open"
        case .capture: "waveform.path.ecg"
        case .rules: "list.bullet.indent"
        case .plugins: "puzzlepiece.extension"
        }
    }

    var tint: Color {
        switch self {
        case .mitm: .blue
        case .capture: .red
        case .rules: .orange
        case .plugins: .purple
        }
    }
}

/// 控制中心样式的两列工具模块。
struct HomeToolsSection: View {
    let open: (HomeTool) -> Void

    private let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]

    var body: some View {
        Section {
            // 一行里有多个可点的东西：用按钮往导航路径里加，不用 NavigationLink（列表会把整行当成一个链接）
            LazyVGrid(columns: columns, spacing: 12) {
                ForEach(HomeTool.allCases, id: \.self) { tool in
                    HomeToolModule(tool: tool) { open(tool) }
                }
            }
            .listRowInsets(EdgeInsets())
            .listRowBackground(Color.clear)
        } header: {
            Text("工具")
        }
    }
}

private struct HomeToolModule: View {
    let tool: HomeTool
    let open: () -> Void

    @ScaledMetric(relativeTo: .body) private var iconSize = 40.0

    private static let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)

    var body: some View {
        Button(action: open) {
            HStack(spacing: 10) {
                Image(systemName: tool.symbol)
                    .font(.system(size: iconSize * 0.42, weight: .semibold))
                    .foregroundStyle(tool.tint)
                    .frame(width: iconSize, height: iconSize)
                    .background(tool.tint.opacity(0.14), in: Circle())

                VStack(alignment: .leading, spacing: 1) {
                    Text(tool.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.primary)

                    Text("开发中")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .lineLimit(1)

                Spacer(minLength: 0)
            }
            .padding(12)
            .background(Color(.secondarySystemGroupedBackground), in: Self.shape)
            .contentShape(Self.shape)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
    }
}

/// 还没做的功能的二级页面。
struct DevelopingPage: View {
    let title: String
    let symbol: String

    var body: some View {
        ContentUnavailableView("开发中", systemImage: symbol, description: Text("「\(title)」还在开发中"))
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
    }
}
