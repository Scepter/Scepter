import Foundation
import UIKit

/// 隧道没运行时的分组：由内核从配置和保存的选择算出启动时的状态（spectra_config_groups），
/// 预选写进选择文件，下次启动生效（docs/design/groups.md 7.1）。不测速，成员都是 unknown。
enum GroupPreview {
    struct Snapshot {
        let groups: [GroupState]
        /// 算这份预览用的配置内容的摘要。点选时要和当前的配置文件一致，否则放弃这次点击。
        /// 没有配置文件时是 nil（也没有分组）。
        let digest: Data?
        /// 选择文件读不出来或者坏了（预览当作没有）。
        let problem: String?
    }

    /// spectra_config_groups 返回的一项。
    private struct Item: Decodable {
        let tag: String
        let type: String
        let members: [Member]
        let selected: String?
    }

    private struct Member: Decodable {
        let tag: String
        let type: String
    }

    /// 预选时配置已经换了：要重新预览、重新选。其他错误（读写文件失败）保留现在的预览。
    struct ConfigChanged: LocalizedError {
        var errorDescription: String? { "配置已经换了，请重新选择" }
    }

    /// 在同一次持锁里读出配置和选择，解锁后算预览。会阻塞，不要在主线程调用。
    static func compute(gate: LockGate) throws -> Snapshot {
        let read = try SharedLock.run(gate: gate) { () -> (Data?, [SavedSelection], String?) in
            let config: Data?
            do {
                config = try Data(contentsOf: AppGroup.file(AppGroup.configFile))
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
                config = nil
            }
            let saved = SavedSelections.load()
            return (config, saved.selections, saved.problem)
        }
        guard let data = read.0 else { return Snapshot(groups: [], digest: nil, problem: nil) }
        let text = try AppGroup.configText(data)
        var detail: UnsafeMutablePointer<CChar>?
        guard let json = spectra_config_groups(text, SavedSelections.json(read.1), &detail) else {
            throw rustFailure("读取分组", detail)
        }
        defer { spectra_string_free(json) }
        let items = try JSONDecoder().decode([Item].self, from: Data(bytes: json, count: strlen(json)))
        let groups = items.map { item in
            GroupState(
                tag: item.tag, type: item.type,
                members: item.members.map { MemberState(tag: $0.tag, type: $0.type, state: "unknown", delayMs: nil, error: nil) },
                selected: item.selected
            )
        }
        return Snapshot(groups: groups, digest: digest(data), problem: read.2)
    }

    /// 预选：按生成这一行的预览校验（selector、目标是直接成员，tag 按字节比较），持锁确认配置没换过，再写文件。
    /// 会阻塞，不要在主线程调用。
    static func commit(group: GroupState, member: String, digest: Data, gate: LockGate) throws {
        guard group.type == "selector" else { throw spectraError("分组 \(group.tag) 不能手动切换") }
        guard group.members.contains(where: { sameTag($0.tag, member) }) else {
            throw spectraError("\(member) 不是分组 \(group.tag) 的成员")
        }
        try SavedSelections.commit(group: group.tag, member: member, gate: gate) {
            let current = try Data(contentsOf: AppGroup.file(AppGroup.configFile))
            guard self.digest(current) == digest else { throw ConfigChanged() }
        }
    }

    /// 现在的配置文件的摘要，没有配置时是 nil，读不出来抛错。不持锁（只用来判断启动前的保存失败还算不算数）。
    static func currentDigest() throws -> Data? {
        do {
            return digest(try Data(contentsOf: AppGroup.file(AppGroup.configFile)))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
    }

    private static func digest(_ data: Data) -> Data {
        configDigest(data)
    }
}

/// 在后台线程上做会持共享锁的事，期间向系统要一点后台时间：App 在共享容器里持着文件锁时被挂起会被杀掉（0xdead10cc）。
/// 后台时间用完后，还在等锁的不再等、还没进去的不再进去；已经在锁里的（只是读写小文件）出来后才交还。
/// 系统不给后台时间时不做，返回错误。
@MainActor
func withBackgroundTime<T>(_ work: @escaping @Sendable (_ gate: LockGate) throws -> T) async -> Result<T, Error> {
    let gate = BackgroundGate()
    let id = UIApplication.shared.beginBackgroundTask(withName: "Spectra 共享文件") { gate.expire() }
    guard id != .invalid else { return .failure(spectraError("系统没有给后台时间，稍后再试")) }
    gate.start(id)
    defer { gate.finish() }
    return await Task.detached { Result { try work(gate) } }.value
}

/// 一次后台时间和锁的进出。状态在后台线程（锁）和主线程（过期回调）之间共享，用 NSLock 保护。
/// 过期时谁都不能再进去。在锁里的（只是读写小文件，毫秒级）等它出来、放开锁再交还：
/// 正常情况下在过期回调返回之前就交还了；等了 1 秒还在锁里（不应该发生）就不在回调里交还，留给它出锁时交还
/// ——持着锁交还后台时间会因为 0xdead10cc 被杀，不交还也会被杀，后者至少给了它做完的机会。
/// `endBackgroundTask` 可以在任何线程上调。
private final class BackgroundGate: LockGate, @unchecked Sendable {
    private let condition = NSCondition()
    private var id = UIBackgroundTaskIdentifier.invalid
    private var expired = false
    private var inside = false

    func start(_ id: UIBackgroundTaskIdentifier) {
        condition.withLock { self.id = id }
    }

    func enter() -> Bool {
        condition.withLock {
            guard !expired else { return false }
            inside = true
            return true
        }
    }

    func leave() {
        let late = condition.withLock { () -> Bool in
            inside = false
            condition.broadcast()
            return expired
        }
        // 过期回调没等到它出来：出来后交还
        if late { finish() }
    }

    /// 过期回调（主线程）：不再让人进去；在锁里的等它出来（最多 1 秒，锁里只有小文件读写），再交还。
    func expire() {
        let out = condition.withLock { () -> Bool in
            expired = true
            let limit = Date().addingTimeInterval(1)
            while inside, condition.wait(until: limit) {}
            return !inside
        }
        if out { finish() }
    }

    /// 交还后台时间，只交一次。
    func finish() {
        let id = condition.withLock { () -> UIBackgroundTaskIdentifier in
            let id = self.id
            self.id = .invalid
            return id
        }
        if id != .invalid { UIApplication.shared.endBackgroundTask(id) }
    }
}
