import Darwin
import Foundation

/// App 和扩展共用的一把跨进程锁，保护配置、分组选择和出站模式这几个文件（docs/design/groups.md 第 7 节）：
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
            guard gate?.enter() ?? true else { throw scepterError(gate?.refusal ?? "") }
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
        scepterError("\(operation)失败：\(String(cString: strerror(errno)))")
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

/// App Group 里一个由 `SharedLock` 保护的小 JSON 文件的读法（docs/design/groups.md 第 7 节）。要在锁里调用。
enum SavedFile {
    /// 严格地读：文件不存在是 nil；读到了但格式不对返回原因（当作 nil）；读不出来（权限、I/O）抛错。
    /// `what` 是提示里它的名字。
    static func read<T: Decodable>(_ file: String, what: String) throws -> (value: T?, problem: String?) {
        let data: Data
        do {
            data = try Data(contentsOf: AppGroup.file(file))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return (nil, nil)
        }
        do {
            return (try JSONDecoder().decode(T.self, from: data), nil)
        } catch {
            return (nil, "保存的\(what)格式不对，忽略：\(error.localizedDescription)")
        }
    }

    /// 启动、预览用：什么问题都当作没有，并说明原因，不影响启动。
    static func load<T: Decodable>(_ file: String, what: String) -> (value: T?, problem: String?) {
        do {
            return try read(file, what: what)
        } catch {
            return (nil, "读取保存的\(what)失败，忽略：\(error.localizedDescription)")
        }
    }
}

/// 用户保存的策略：分组选择和出站模式。启动、预览时在同一次持锁里读出来，交给内核。
struct SavedPolicy: Sendable {
    let selections: [SavedSelection]
    let mode: OutboundMode?
    let problems: Problems

    /// 文件读不出来或者坏了：当作没有，照常启动、预览，各记一条警告。按文件分开：App 把分组选择的问题显示在策略页，
    /// 出站模式的显示在首页。
    struct Problems: Equatable, Sendable {
        var selections: String?
        var mode: String?

        static let none = Problems()

        var all: [String] { [selections, mode].compactMap { $0 } }
    }

    /// 要在 `SharedLock` 里调用。
    static func load() -> SavedPolicy {
        let selections = SavedSelections.load()
        let mode = SavedMode.load()
        return SavedPolicy(
            selections: selections.selections, mode: mode.mode,
            problems: Problems(selections: selections.problem, mode: mode.problem)
        )
    }

    /// 交给 scepter_prepare、scepter_config_groups 的分组选择。
    var selectionsJSON: String { SavedSelections.json(selections) }
}

/// 扩展启动时一次取定的输入：配置和保存的策略在同一次持锁里读出来。
struct StartInputs {
    let config: Data
    let saved: SavedPolicy

    /// 等锁最多 10 秒：生命周期队列不能一直等（停止也排在它后面），等不到就让这次启动失败。
    static func read() throws -> StartInputs {
        try SharedLock.run(gate: DeadlineGate(seconds: 10)) {
            let config = try Data(contentsOf: AppGroup.file(AppGroup.configFile))
            return StartInputs(config: config, saved: SavedPolicy.load())
        }
    }
}
