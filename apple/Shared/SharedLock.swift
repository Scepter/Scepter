import Darwin
import Foundation

/// App 和扩展共用的一把跨进程锁，保护配置和分组选择这两个文件（docs/design/groups.md 第 7 节）：
/// 选择的读改写、App 导入配置的最后一步替换、扩展启动时取快照都要拿着它。
/// 锁的是一个不会被替换、删除的旁路文件：配置和选择都是原子替换写的，替换后 inode 就变了，锁不住。
///
/// 锁里只做短的文件读写；解析 YAML、调 FFI、等 IPC 都放在锁外。
/// App 在共享容器里持着文件锁时被挂起会被系统杀掉（0xdead10cc），App 里要在后台任务里调用（见 `withBackgroundTime`）。
enum SharedLock {
    static let file = "shared.lock"

    /// 持锁的期间：App 要保证持锁时不被挂起（见 `BackgroundGate`），扩展用默认的 `nil`。
    static func run<T>(gate: LockGate? = nil, _ body: () throws -> T) throws -> T {
        let url = try AppGroup.file(file)
        let fd = open(url.path, O_RDWR | O_CREAT | O_CLOEXEC, 0o644)
        guard fd >= 0 else { throw posixError("打开锁文件") }
        defer { close(fd) }
        // 不阻塞地试：等锁期间后台时间用完就不再等（阻塞的 flock 没法取消）。
        // 每次试之前先进 gate：拿到锁的那一刻就已经在 gate 里，后台时间不会在这之间被交还
        while true {
            guard gate?.enter() ?? true else { throw spectraError(gate?.refusal ?? "") }
            if flock(fd, LOCK_EX | LOCK_NB) == 0 { break }
            let error = errno
            gate?.leave()
            guard error == EWOULDBLOCK || error == EINTR else {
                errno = error
                throw posixError("加锁")
            }
            usleep(5_000)
        }
        let result = Result { try body() }
        // 先放锁，再告诉 gate 出来了（它这时才能交还后台时间）
        flock(fd, LOCK_UN)
        gate?.leave()
        return try result.get()
    }

    private static func posixError(_ operation: String) -> NSError {
        spectraError("\(operation)失败：\(String(cString: strerror(errno)))")
    }
}

/// 进出锁的许可：App 的后台时间用完后不能再进去；在里面时要等出来才交还后台时间。
protocol LockGate: AnyObject, Sendable {
    /// 每次试着加锁之前调用，返回 false 就不再试。
    func enter() -> Bool
    /// 没拿到锁、或者放开锁之后调用。
    func leave()
    /// `enter` 返回 false 时报的错。
    var refusal: String { get }
}

extension LockGate {
    var refusal: String { "App 进入后台，没有完成" }
}

/// 等锁有个期限：到了就不再等（扩展在生命周期队列上保存选择时用，不能让队列一直等锁，docs/design/app-ipc.md 第 4 节）。
/// 只限制等锁，拿到锁之后照常做完。
final class DeadlineGate: LockGate, @unchecked Sendable {
    private let deadline: DispatchTime

    init(seconds: Double) {
        deadline = .now() + seconds
    }

    func enter() -> Bool { DispatchTime.now() < deadline }
    func leave() {}
    var refusal: String { "等共享锁超时" }
}

/// 扩展启动时一次取定的输入：配置和保存的选择在同一次持锁里读出来。
struct StartInputs {
    let config: Data
    let selections: [SavedSelection]
    /// 选择文件读不出来或者坏了：当作没有，照常启动，记一条警告。
    let selectionProblem: String?

    /// 等锁最多 10 秒：生命周期队列不能一直等（停止也排在它后面），等不到就让这次启动失败。
    static func read() throws -> StartInputs {
        try SharedLock.run(gate: DeadlineGate(seconds: 10)) {
            let config = try Data(contentsOf: AppGroup.file(AppGroup.configFile))
            let saved = SavedSelections.load()
            return StartInputs(config: config, selections: saved.selections, selectionProblem: saved.problem)
        }
    }
}
