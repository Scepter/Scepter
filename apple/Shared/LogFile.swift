import Darwin
import Foundation

enum LogFile {
    private static let fileLimit: UInt64 = 1024 * 1024
    private static let tailLimit: UInt64 = 64 * 1024

    // App 的清空、读取和扩展的写入、轮转都锁同一个 inode。关闭 fd 时 Darwin 释放锁。
    private static func handle(at url: URL, flags: Int32) throws -> FileHandle {
        let fd = open(url.path, flags | O_CLOEXEC, S_IRUSR | S_IWUSR)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    /// 拿着锁打开文件，做完关掉。带 `gate`（App）时不阻塞地试加锁，规则和 `SharedLock.run` 一样：
    /// 每次试之前进 gate（后台时间用完就不再试），关掉 fd、放开锁之后才出来（这时才能交还后台时间）。
    /// App 持着共享容器里的文件锁时被挂起会被系统杀掉（0xdead10cc）。扩展不带 gate，阻塞地等。
    private static func withHandle<T>(
        at url: URL, flags: Int32, gate: LockGate?, _ body: (FileHandle) throws -> T
    ) throws -> T {
        guard let gate else {
            let file = try handle(at: url, flags: flags)
            defer { try? file.close() }
            return try body(file)
        }
        while true {
            guard gate.enter() else { throw scepterError(gate.refusal) }
            // 普通文件上 O_NONBLOCK 只影响加锁：拿不到锁时 open 失败（EWOULDBLOCK），读写照常
            let fd = open(url.path, flags | O_CLOEXEC | O_NONBLOCK, S_IRUSR | S_IWUSR)
            if fd >= 0 {
                let result = Result { try body(FileHandle(fileDescriptor: fd, closeOnDealloc: false)) }
                close(fd)
                gate.leave()
                return try result.get()
            }
            let error = errno
            gate.leave()
            guard error == EWOULDBLOCK || error == EINTR else {
                throw POSIXError(POSIXErrorCode(rawValue: error) ?? .EIO)
            }
            usleep(5_000)
        }
    }

    /// 追加若干行（`data` 以换行结尾）。扩展把攒下的行一次写进来，见 TunnelLog。
    static func append(_ data: Data, to url: URL) throws {
        let file = try handle(at: url, flags: O_CREAT | O_RDWR | O_EXLOCK)
        defer { try? file.close() }
        let end = try file.seekToEnd()
        try file.write(contentsOf: data)

        let size = end + UInt64(data.count)
        if size > fileLimit {
            try file.seek(toOffset: size - fileLimit / 2)
            let tail = try file.read(upToCount: Int(fileLimit / 2)) ?? Data()
            // 轮转后从一条完整的日志开始。
            let start = tail.firstIndex(of: 0x0A).map { tail.index(after: $0) } ?? tail.endIndex
            try file.truncate(atOffset: 0)
            try file.seek(toOffset: 0)
            try file.write(contentsOf: tail[start...])
        }
    }

    static func tail(at url: URL, gate: LockGate? = nil) throws -> String {
        do {
            return try withHandle(at: url, flags: O_RDONLY | O_SHLOCK, gate: gate) { file in
                let size = try file.seekToEnd()
                let count = min(size, tailLimit)
                try file.seek(toOffset: size - count)
                let data = try file.read(upToCount: Int(count)) ?? Data()
                // 64 KiB 的边界可能落在 UTF-8 字符中间。
                return String(decoding: data.drop(while: { $0 & 0xC0 == 0x80 }), as: UTF8.self)
            }
        } catch let error as POSIXError where error.code == .ENOENT {
            return ""
        }
    }

    static func clear(at url: URL, gate: LockGate? = nil) throws {
        try withHandle(at: url, flags: O_CREAT | O_RDWR | O_EXLOCK, gate: gate) { file in
            try file.truncate(atOffset: 0)
        }
    }
}
