#if BENCH
import SwiftUI

/// 主界面上的性能测试入口（只在 Bench 构建配置里有）：共享目录里有 `bench.json` 时显示。
struct BenchSection: View {
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject var runner: BenchRunner
    @ObservedObject var vpn: TunnelController

    var body: some View {
        Group {
            if let plan = runner.plan {
                Section("性能测试（\(BenchPlan.file)）") {
                    Button(runner.running ? "进行中：\(runner.current)" : "开始（\(plan.steps.count) 步）") {
                        Task { await runner.run(plan) }
                    }
                    .disabled(runner.running || runner.poisoned || vpn.status != .connected)
                    if runner.poisoned {
                        Text("有步骤超时，重启 App 后再测").font(.caption).foregroundStyle(.red)
                    }
                    if !runner.lastResult.isEmpty {
                        Text(runner.lastResult).font(.caption).foregroundStyle(.secondary)
                    }
                }
            } else if let error = runner.planError {
                Section("性能测试（\(BenchPlan.file)）") {
                    Text(error).foregroundStyle(.red)
                }
            }
        }
        .task { runner.reload() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active, !runner.running { runner.reload() }
        }
    }
}
#endif
