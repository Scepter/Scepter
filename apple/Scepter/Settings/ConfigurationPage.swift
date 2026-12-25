import SwiftUI
import UniformTypeIdentifiers

/// 配置文件：点一份就用它，左滑或者长按查看、改名、删除，右上角导入。
struct ConfigurationPage: View {
    @ObservedObject var vpn: TunnelController
    @State private var importing = false
    /// 导入的文件和已有的一份重名，等用户决定。
    @State private var duplicate: Duplicate?
    @State private var viewing: Configuration?
    @State private var renaming: Configuration?
    @State private var newName = ""
    @State private var deleting: Configuration?

    private struct Duplicate {
        let url: URL
        let existing: Configuration
    }

    var body: some View {
        List {
            if !vpn.configs.isEmpty {
                Section("本地配置") {
                    ForEach(vpn.configs) { row($0) }
                }
            }

            if vpn.importedWhileRunning && !vpn.applying {
                Section {
                    Button("立即应用", systemImage: "checkmark.circle") { vpn.applyConfig() }
                } footer: {
                    Text("隧道还在用原来的配置。应用时不用重新连接，正在传输的 TCP 连接不会断")
                }
            }

            if let error = vpn.applyError { failure("没有换上新的配置", error) }
            if let error = vpn.configError { failure("配置文件出错", error) }
        }
        .overlay {
            if vpn.configs.isEmpty && vpn.configError == nil {
                ContentUnavailableView {
                    Label("还没有配置", systemImage: "doc")
                } actions: {
                    Button("导入配置文件") { importing = true }
                }
            }
        }
        .navigationTitle("配置文件")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("导入配置文件", systemImage: "plus") { importing = true }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.yaml, .plainText]) { result in
            // 取消选择时什么都不做
            guard case .success(let url) = result else { return }
            let name = ConfigurationLibrary.name(for: url)
            if let existing = vpn.configs.first(where: { $0.name == name }) {
                duplicate = Duplicate(url: url, existing: existing)
            } else {
                Task { await vpn.importConfig(url, name: name) }
            }
        }
        .alert(
            "已经有「\(duplicate?.existing.name ?? "")」", isPresented: $duplicate.isPresent, presenting: duplicate
        ) { item in
            Button("替换") { Task { await vpn.replaceConfig(item.existing, with: item.url) } }
            Button("保留两份") {
                let name = ConfigurationLibrary.unusedName(item.existing.name, among: vpn.configs)
                Task { await vpn.importConfig(item.url, name: name) }
            }
            Button("取消", role: .cancel) {}
        } message: { _ in
            Text("替换时保留原来选过的节点")
        }
        .alert("重命名", isPresented: $renaming.isPresent, presenting: renaming) { item in
            TextField("名字", text: $newName)
            Button("取消", role: .cancel) {}
            Button("完成") { Task { await vpn.renameConfig(item, to: newName) } }
        }
        .alert(
            "删除「\(deleting?.name ?? "")」？", isPresented: $deleting.isPresent, presenting: deleting
        ) { item in
            Button("删除", role: .destructive) { Task { await vpn.deleteConfig(item) } }
            Button("取消", role: .cancel) {}
        } message: { _ in
            Text("选过的节点也会一起删掉")
        }
        .sheet(item: $viewing) { ConfigurationContentPage(config: $0) }
    }

    private func row(_ item: Configuration) -> some View {
        let selected = item.id == vpn.config?.id
        return Button {
            Task { await vpn.selectConfig(item) }
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
                    .opacity(selected ? 1 : 0)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(item.name)
                    Text(detail(item))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if selected && vpn.applying { ProgressView() }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(vpn.applying)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if vpn.canDelete(item) {
                // 不用 destructive：左滑时系统会先把这一行收走，这里还要确认
                Button("删除", systemImage: "trash") { deleting = item }.tint(.red)
            }
            renameButton(item).tint(.orange)
            viewButton(item).tint(.blue)
        }
        .contextMenu {
            viewButton(item)
            renameButton(item)
            if vpn.canDelete(item) {
                Button("删除", systemImage: "trash", role: .destructive) { deleting = item }
            }
        }
    }

    private func renameButton(_ item: Configuration) -> some View {
        Button("重命名", systemImage: "pencil") {
            newName = item.name
            renaming = item
        }
    }

    private func viewButton(_ item: Configuration) -> some View {
        Button("查看", systemImage: "doc.text.magnifyingglass") { viewing = item }
    }

    private func detail(_ item: Configuration) -> String {
        var parts = [bytes(UInt64(item.size))]
        if let modified = item.modified {
            parts.insert(modified.formatted(date: .abbreviated, time: .shortened), at: 0)
        }
        // 选中的还没换上：说清楚正在用的是哪一份
        if vpn.importedWhileRunning, item.digest == vpn.runningDigest { parts.append("隧道正在使用") }
        return parts.joined(separator: " · ")
    }

    private func failure(_ title: String, _ message: String) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 4) {
                Label(title, systemImage: "exclamationmark.triangle").foregroundStyle(.red)
                Text(message).font(.footnote).foregroundStyle(.secondary).textSelection(.enabled)
            }
        }
    }
}

/// 一份配置的内容，只读。
private struct ConfigurationContentPage: View {
    let config: Configuration
    @Environment(\.dismiss) private var dismiss
    @State private var content: Result<String, Error>?

    var body: some View {
        NavigationStack {
            Group {
                switch content {
                case nil: ProgressView()
                case .success(let text): ReadOnlyText(text: text).ignoresSafeArea()
                case .failure(let error):
                    ContentUnavailableView(
                        "读不出来", systemImage: "exclamationmark.triangle", description: Text(error.localizedDescription)
                    )
                }
            }
            .navigationTitle(config.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
        .task {
            let id = config.id
            content = await Task.detached { Result { try ConfigurationLibrary.text(of: id) } }.value
        }
    }
}

/// 等宽的长文本，长行折行。不用 SwiftUI 的 `Text`：几百行、其中有近千个字符的长行时，
/// 不折行的 `Text` 整个显示成空白。
/// `UITextView` 只排、只画看得见的部分。
private struct ReadOnlyText: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView()
        view.isEditable = false
        view.alwaysBounceVertical = true
        // 内容从标题栏下面滚过去，渐隐，不要一条硬边
        view.topEdgeEffect.style = .soft
        view.backgroundColor = .systemBackground
        view.textContainerInset = UIEdgeInsets(top: 12, left: 12, bottom: 24, right: 12)
        view.textContainer.lineBreakMode = .byCharWrapping
        view.adjustsFontForContentSizeCategory = true
        view.font = UIFontMetrics(forTextStyle: .caption1)
            .scaledFont(for: .monospacedSystemFont(ofSize: 12, weight: .regular))
        view.textColor = .label
        // YAML 里的地址、数字不当成链接
        view.dataDetectorTypes = []
        view.text = text
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {}
}

private extension Optional {
    /// `$item.isPresent` 给 `isPresented` 用：关掉时清空。
    var isPresent: Bool {
        get { if case .some = self { true } else { false } }
        set { if !newValue { self = nil } }
    }
}
