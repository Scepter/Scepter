import SwiftUI

private actor LogReader {
    func tail() throws -> String { try LogFile.tail(at: AppGroup.file(AppGroup.logFile)) }
    func clear() throws { try LogFile.clear(at: AppGroup.file(AppGroup.logFile)) }
}

struct LogView: View {
    @State private var reader = LogReader()
    @State private var text = ""
    @State private var clearGeneration = 0
    @State private var errorMessage: String?
    @State private var paused = false
    @State private var routesOnly = false

    private var visibleText: String {
        guard routesOnly else { return text }
        return text.split(separator: "\n").filter { $0.contains(" -> ") }.joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle("只看路由行", isOn: $routesOnly)
            if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
            Divider()
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(verbatim: visibleText)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                        Color.clear.frame(height: 1).id("bottom")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .onChange(of: visibleText, initial: true) { _, _ in
                    proxy.scrollTo("bottom", anchor: .bottom)
                }
            }
        }
        .padding(.horizontal)
        .navigationTitle("日志")
        .toolbar {
            Button(paused ? "继续" : "暂停") { paused.toggle() }
            Button("清空") {
                Task {
                    do {
                        try await reader.clear()
                        clearGeneration += 1
                        text = ""
                        errorMessage = nil
                    } catch {
                        errorMessage = error.localizedDescription
                    }
                }
            }
        }
        .task(id: paused) {
            guard !paused else { return }
            while !Task.isCancelled {
                do {
                    let generation = clearGeneration
                    let latest = try await reader.tail()
                    try Task.checkCancellation()
                    if generation == clearGeneration { text = latest }
                    errorMessage = nil
                } catch is CancellationError {
                    return
                } catch {
                    errorMessage = error.localizedDescription
                }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }
}
