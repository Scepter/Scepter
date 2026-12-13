#if BENCH
import Foundation

/// 性能测试用（只在 Bench 构建配置里编译，见 apple/bench/README.md）：共享目录里有 `perf.json`
/// （`{"interval": 秒数}`）时，隧道运行期间按这个间隔采样一次，每次一行 JSON 追加到 `stats.jsonl`：
/// `{"t": Unix 毫秒, "pid": 扩展进程, "reader": 读取 API, "kernel": scepter_stats 的结果, "process": ProcessMetrics}`。
/// 分析时只在同一个进程的采样之间做差。`log` 可以改内核的日志过滤规则（比如 `warn`），测日志本身的开销。
struct PerfSettings: Decodable {
    static let file = "perf.json"
    static let output = "stats.jsonl"

    let interval: Double
    var log: String?
    /// 只换读取 API，写回仍用 writePackets。
    var readPacketObjects: Bool?

    var reader: String { readPacketObjects == true ? "readPacketObjects" : "readPackets" }

    static func load() -> PerfSettings? {
        guard let url = try? AppGroup.file(file), let data = try? Data(contentsOf: url) else { return nil }
        guard let settings = try? JSONDecoder().decode(Self.self, from: data), settings.interval >= 0.1 else {
            return nil
        }
        return settings
    }
}

final class StatsSampler {
    private let timer: DispatchSourceTimer
    private let output: FileHandle

    /// `kernel` 在 `queue` 上调用（和内核句柄的其他调用串行），返回 `scepter_stats` 的 JSON。
    /// 打不开输出文件时返回 nil；之后写入失败时停止采样，原因交给 `failed`（也在 `queue` 上）。
    init?(settings: PerfSettings, queue: DispatchQueue, kernel: @escaping () -> String?,
          failed: @escaping (String) -> Void) {
        guard let url = try? AppGroup.file(PerfSettings.output) else { return nil }
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil)
        }
        guard let output = try? FileHandle(forWritingTo: url) else { return nil }
        _ = try? output.seekToEnd()
        self.output = output
        timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now(), repeating: settings.interval, leeway: .milliseconds(20))
        let pid = ProcessInfo.processInfo.processIdentifier
        timer.setEventHandler { [weak timer] in
            guard let text = kernel(),
                  let stats = try? JSONSerialization.jsonObject(with: Data(text.utf8)) else { return }
            let sample: [String: Any] = [
                "t": Int64(Date().timeIntervalSince1970 * 1000),
                "pid": pid,
                "reader": settings.reader,
                "kernel": stats,
                "process": ProcessMetrics.sample().json,
            ]
            guard let line = try? JSONSerialization.data(withJSONObject: sample, options: [.sortedKeys]) else { return }
            do {
                try output.write(contentsOf: line + Data("\n".utf8))
            } catch {
                timer?.cancel()
                failed("写 \(PerfSettings.output) 失败，停止采样：\(error.localizedDescription)")
            }
        }
        timer.resume()
    }

    func stop() {
        timer.cancel()
        try? output.close()
    }
}
#endif
