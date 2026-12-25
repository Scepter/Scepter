import Foundation
import UIKit

/// 策略页上的一次切换：selector 分组换成员，或者换出站模式。在线经扩展切换，离线预选写文件，两种走同一条路
/// （docs/design/mode.md 第 6 节）。
enum PolicyChoice: Sendable {
    /// 分组（点击时显示的那一份）换到直接成员。
    case member(GroupState, String)
    case mode(OutboundMode)

    /// 在线发给扩展的命令。
    var command: TunnelCommand {
        switch self {
        case .member(let group, let member): .select(group: group.tag, member: member)
        case .mode(let mode): .setMode(mode)
        }
    }

    /// 选的是哪一项：同一项后面的选择覆盖前面的，待确认的选择、保存失败的记录按它找。
    var key: Key {
        switch self {
        case .member(let group, _): .group(Data(group.tag.utf8))
        case .mode: .mode
        }
    }

    /// 切换到的是什么，提示里用。
    var target: String {
        switch self {
        case .member(_, let member): member
        case .mode(let mode): mode.title
        }
    }

    /// 分组按 tag 的 UTF-8 字节区分（和 PolicyGroup 的 ID 一样，见 Groups.swift 的 sameTag）。
    enum Key: Hashable, Sendable {
        case group(Data)
        case mode

        /// 保存的选择是不是跟着配置的：分组的选择只对有这个分组的配置有意义，出站模式换了配置也照样用。
        var perConfig: Bool {
            if case .group = self { return true }
            return false
        }

        /// 提示里的名字。
        var title: String {
            switch self {
            case .group(let tag): "分组 \(String(decoding: tag, as: UTF8.self))"
            case .mode: "出站模式"
            }
        }
    }
}

extension OutboundMode {
    var title: String {
        switch self {
        case .rule: "规则"
        case .global: "全局"
        case .direct: "直连"
        }
    }
}

/// 隧道没运行时的策略：由内核从配置和保存的选择算出启动时的分组和出站模式（scepter_preview），
/// 预选由内核写进文件（scepter_preselect），下次启动生效（docs/design/groups.md 7.1）。不测速，成员都是 unknown。
enum GroupPreview {
    struct Snapshot {
        let groups: [GroupState]
        /// 没有配置文件时是 nil。
        let mode: ModeState?
        /// 算这份预览用的配置内容的摘要。点选时要和当前的配置文件一致，否则放弃这次点击。
        /// 没有配置文件时是 nil（也没有分组）。
        let digest: Data?
        /// 选择、模式文件读不出来或者坏了（预览当作没有）。
        let problems: PolicyProblems
        /// 算这份预览的输入，预选时用它。没有配置文件时是 nil。
        let inputs: KernelInputs?
    }

    /// scepter_preview 的结果。
    private struct Preview: Decodable {
        let groups: [Item]
        let mode: ModeState
        let problems: PolicyProblems
    }

    private struct Item: Decodable {
        let tag: String
        let type: String
        let members: [Member]
        let selected: String?
        let ui: GroupUI?
    }

    private struct Member: Decodable {
        let tag: String
        let type: String
    }

    /// 预选时配置已经换了：要重新预览、重新选。其他错误（读写文件失败）保留现在的预览。
    struct ConfigChanged: LocalizedError {
        var errorDescription: String? { "配置已经换了，请重新选择" }
    }

    /// 读输入、算预览。会阻塞，不要在主线程调用。
    static func compute(gate: LockGate) throws -> Snapshot {
        guard let inputs = try KernelInputs.load(gate: gate) else {
            return Snapshot(groups: [], mode: nil, digest: nil, problems: .none, inputs: nil)
        }
        let preview = try inputs.withHandle { handle -> Preview in
            var detail: UnsafeMutablePointer<CChar>?
            guard let json = scepter_preview(handle, &detail) else { throw rustFailure("读取分组", detail) }
            defer { scepter_string_free(json) }
            return try JSONDecoder().decode(Preview.self, from: Data(bytes: json, count: strlen(json)))
        }
        let groups = preview.groups.map { item in
            GroupState(
                tag: item.tag, type: item.type,
                members: item.members.map { MemberState(tag: $0.tag, type: $0.type, state: "unknown", delayMs: nil, error: nil) },
                selected: item.selected,
                ui: item.ui
            )
        }
        return Snapshot(
            groups: groups, mode: preview.mode, digest: inputs.digest, problems: preview.problems, inputs: inputs
        )
    }

    /// 预选：内核按生成这一行的那份输入检查目标，持锁确认配置没换过，再写文件。会阻塞，不要在主线程调用。
    static func commit(_ choice: PolicyChoice, inputs: KernelInputs, gate: LockGate) throws {
        var detail: UnsafeMutablePointer<CChar>?
        let result = try inputs.withHandle { handle in
            try withLockGate(gate) { gate -> Int32 in
                switch choice {
                case .member(let group, let member):
                    // 传给 C 时 NUL 后面的部分会被截掉。配置里的 tag 不会有 NUL
                    guard !group.tag.utf8.contains(0), !member.utf8.contains(0) else {
                        throw scepterError("分组或成员的名字里有 NUL")
                    }
                    return scepter_preselect(handle, group.tag, member, gate, &detail)
                case .mode(let mode):
                    return scepter_preselect_mode(handle, mode.rawValue, gate, &detail)
                }
            }
        }
        switch result {
        case 0: return
        case 1: throw ConfigChanged()
        default: throw rustFailure("保存选择", detail)
        }
    }

    /// 现在的配置文件的摘要，没有配置时是 nil，读不出来抛错。不持锁（只用来判断启动前的保存失败还算不算数）。
    static func currentDigest() throws -> Data? {
        do {
            return configDigest(try Data(contentsOf: ConfigurationLibrary.currentFile()))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
    }
}

/// 在后台线程上做会持共享锁的事，期间向系统要一点后台时间：App 在共享容器里持着文件锁时被挂起会被杀掉（0xdead10cc）。
/// 后台时间用完后，还在等锁的不再等、还没进去的不再进去；已经在锁里的（只是读写小文件）出来后才交还。
/// 系统不给后台时间时不做，返回错误。
@MainActor
func withBackgroundTime<T>(_ work: @escaping @Sendable (_ gate: LockGate) throws -> T) async -> Result<T, Error> {
    let gate = BackgroundGate()
    let id = UIApplication.shared.beginBackgroundTask(withName: "Scepter 共享文件") { gate.expire() }
    guard id != .invalid else { return .failure(scepterError("系统没有给后台时间，稍后再试")) }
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
