import Foundation
import os.log

private let rustLog: @convention(c) (UnsafeMutableRawPointer?, Int32, UnsafePointer<CChar>?) -> Void = {
    context, level, message in
    guard let context, let message else { return }
    let sink = Unmanaged<TunnelLog>.fromOpaque(context).takeUnretainedValue()
    sink.write(level, String(cString: message))
}

/// 扩展的日志文件：内核的告警、错误（回调只收 WARN 以上，INFO 以下只进内核的日志缓冲，App 隧道连着时经 IPC 读，
/// docs/design/connections.md 第 5 节），和扩展自己的生命周期日志。写进共享目录的文件，隧道没在运行时
/// （启动失败、被系统停掉）App 也能读到；WARN、ERROR 同时发到系统日志。
///
/// 内核的回调在记日志的那个线程上：通常是内核的工作线程，也可能是正在调用内核的线程（比如包流的输入队列，
/// scepter.h 的 scepter_log_fn）。这里只把这一行放进内存里的待写列表就返回，不同步等任何队列；日志队列上一次取走
/// 所有待写的行，一次写进文件。连接多的时候日志很密，逐行打开、加锁、写、关文件会占掉内核大部分 CPU（真机实测）。
/// 待写的行有上限（条数和字节数），写不过来时从最旧的丢起，直到两项都回到上限的一半，并记一行丢了多少。
final class TunnelLog {
    static let shared = TunnelLog()

    /// 待写的行最多攒这么多条、这么多字节。
    private static let pendingLines = 4096
    private static let pendingBytes = 1 << 20
    /// 一条日志最长这么多字节，超出的截掉。
    private static let lineLimit = 16 << 10

    private let queue = DispatchQueue(label: "com.zayrick.scepter.log", qos: .utility)
    private let system = OSLog(subsystem: AppGroup.providerID, category: "tunnel")
    private let file = Result { try AppGroup.file(AppGroup.logFile) }
    private let timestamp = ISO8601DateFormatter()

    private let lock = NSLock()
    /// 待写的行：时间、级别、内容、估计的字节数（内容加上时间和级别标签）。
    private var pending: [(date: Date, level: Int32, message: String, size: Int)] = []
    private var bytes = 0
    private var dropped = 0
    /// 日志队列上已经排了一次写入，新来的行等它一起写。
    private var scheduled = false

    private init() {
        timestamp.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    }

    func install(filter: String? = nil) {
        // shared 在扩展进程内常驻。替换或清除回调时 Rust 会等待正在执行的回调返回。
        scepter_set_logger(rustLog, Unmanaged.passUnretained(self).toOpaque(), filter, SCEPTER_LOG_WARN)
    }

    func write(_ level: Int32, _ message: String) {
        let date = Date()
        var message = message
        if message.utf8.count > Self.lineLimit {
            message = String(decoding: message.utf8.prefix(Self.lineLimit), as: UTF8.self) + "…（截断）"
        }
        // 时间和级别标签另算 40 字节左右，空行也不是不要钱
        let size = message.utf8.count + 40
        lock.lock()
        pending.append((date, level, message, size))
        bytes += size
        if pending.count > Self.pendingLines || bytes > Self.pendingBytes {
            // 一次丢到一半以下，免得之后每来一行都要丢一次
            var drop = 0
            while drop < pending.count
                && (pending.count - drop > Self.pendingLines / 2 || bytes > Self.pendingBytes / 2) {
                bytes -= pending[drop].size
                drop += 1
            }
            dropped += drop
            pending.removeFirst(drop)
        }
        let schedule = !scheduled
        scheduled = true
        lock.unlock()
        if schedule {
            queue.async { self.drain() }
        }
    }

    /// 在日志队列上：取走所有待写的行，一次写进文件。
    private func drain() {
        lock.lock()
        let lines = pending
        let lost = dropped
        pending = []
        bytes = 0
        dropped = 0
        scheduled = false
        lock.unlock()

        guard !lines.isEmpty || lost > 0 else { return }
        var data = Data(capacity: lines.reduce(64) { $0 + $1.size })
        if lost > 0 {
            data.append(contentsOf: "\(timestamp.string(from: Date())) [WARN] 日志写不过来，丢了 \(lost) 行\n".utf8)
        }
        for (date, level, message, _) in lines {
            let label: String
            switch level {
            case SCEPTER_LOG_ERROR: label = "ERROR"
            case SCEPTER_LOG_WARN:  label = "WARN"
            case SCEPTER_LOG_DEBUG: label = "DEBUG"
            case SCEPTER_LOG_TRACE: label = "TRACE"
            default:                label = "INFO"
            }
            let line = "\(timestamp.string(from: date)) [\(label)] \(message)"
            if level == SCEPTER_LOG_ERROR || level == SCEPTER_LOG_WARN {
                os_log("%{public}@", log: system, type: level == SCEPTER_LOG_ERROR ? .error : .default, line)
            }
            data.append(contentsOf: line.utf8)
            data.append(0x0A)
        }
        do {
            try LogFile.append(data, to: file.get())
        } catch {
            os_log("共享日志写入失败 %{public}@", log: system, type: .error, error.localizedDescription)
        }
    }

    // 仅在生命周期队列调用，确保 NE 收到错误或停止完成时日志已经落盘。
    func flush() {
        queue.sync { drain() }
    }
}
