import Foundation
import os.log

private let rustLog: @convention(c) (UnsafeMutableRawPointer?, Int32, UnsafePointer<CChar>?) -> Void = {
    context, level, message in
    guard let context, let message else { return }
    let sink = Unmanaged<TunnelLog>.fromOpaque(context).takeUnretainedValue()
    sink.write(level, String(cString: message))
}

final class TunnelLog {
    static let shared = TunnelLog()

    private let queue = DispatchQueue(label: "com.zayrick.spectra.log", qos: .utility)
    private let system = OSLog(subsystem: AppGroup.providerID, category: "tunnel")
    private let file = Result { try AppGroup.file(AppGroup.logFile) }
    private let timestamp = ISO8601DateFormatter()

    private init() {
        timestamp.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    }

    func install() {
        // shared 在扩展进程内常驻。替换或清除回调时 Rust 会等待正在执行的回调返回。
        spectra_set_logger(rustLog, Unmanaged.passUnretained(self).toOpaque(), nil)
    }

    func write(_ level: Int32, _ message: String) {
        let date = Date()
        queue.async {
            let label: String
            let type: OSLogType
            switch level {
            case SPECTRA_LOG_ERROR: (label, type) = ("ERROR", .error)
            case SPECTRA_LOG_WARN:  (label, type) = ("WARN", .default)
            case SPECTRA_LOG_DEBUG: (label, type) = ("DEBUG", .debug)
            case SPECTRA_LOG_TRACE: (label, type) = ("TRACE", .debug)
            default:                (label, type) = ("INFO", .info)
            }
            let line = "\(self.timestamp.string(from: date)) [\(label)] \(message)"
            os_log("%{public}@", log: self.system, type: type, line)
            do {
                try LogFile.append(line, to: self.file.get())
            } catch {
                os_log("共享日志写入失败 %{public}@", log: self.system, type: .error, error.localizedDescription)
            }
        }
    }

    // 仅在生命周期队列调用，确保 NE 收到错误或停止完成时日志已经落盘。
    func flush() {
        queue.sync {}
    }
}
