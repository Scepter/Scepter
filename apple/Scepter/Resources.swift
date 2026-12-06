import Foundation
import UIKit

// 远程规则集的资源管理（docs/design/rule-set.md 7.5）：App 不开 VPN 也能看状态、下载。
// 下载只写候选版本，下次启动隧道时扩展检查后换上；状态是磁盘上的版本，不是隧道正在用的。

/// 一个版本：字节数、下载时间、上次确认时间（Unix 秒）。
struct ResourceVersion: Decodable, Equatable {
    let size: UInt64
    let fetchedAt: Date
    let validatedAt: Date

    enum CodingKeys: String, CodingKey {
        case size
        case fetchedAt = "fetched-at"
        case validatedAt = "validated-at"
    }
}

/// 一份远程名单的状态（scepter_resources 的一项）。
struct ResourceStatus: Decodable, Equatable, Identifiable {
    let tag: String
    let url: String
    let interval: TimeInterval
    let detour: String?
    let current: ResourceVersion?
    let candidate: ResourceVersion?
    let checkedAt: Date?
    let error: String?
    let due: Date?

    var id: String { tag }
    /// 还没有能用的版本：启动不了。
    var isMissing: Bool { current == nil && candidate == nil }

    enum CodingKeys: String, CodingKey {
        case tag, url, interval, detour, current, candidate, error, due
        case checkedAt = "checked-at"
    }
}

/// 一次更新的结果（scepter_update_resources）。
struct ResourceReport: Decodable, Equatable {
    struct Item: Decodable, Equatable {
        let tag: String
        let ok: Bool
        let changed: Bool
        let error: String?
    }

    let items: [Item]
    /// 下次启动能成功。
    let ready: Bool
    let missing: [String]
    let checkError: String?
    /// 下载了、但和其余名单合起来检查不过的新版本：下次启动丢掉，照旧用当前版本。
    let rejected: [String]

    enum CodingKeys: String, CodingKey {
        case items, ready, missing, rejected
        case checkError = "check-error"
    }

    /// 没准备好的原因，给启动失败时看。
    var problem: String {
        var parts = items.compactMap { item in item.error.map { "\(item.tag)：\($0)" } }
        if let checkError { parts.append(checkError) }
        if parts.isEmpty, !missing.isEmpty { parts.append("还没下载：\(missing.joined(separator: "、"))") }
        return parts.joined(separator: "\n")
    }
}

/// 调内核的阻塞函数。不要在主线程调用。
enum ResourceService {
    /// 读配置和保存的分组选择（选择在共享锁里读）。没有配置时返回 nil。
    static func inputs(gate: LockGate) throws -> (config: String, selections: String)? {
        guard let config = try ConfigurationFile.current() else { return nil }
        let saved = try SharedLock.run(gate: gate) { SavedPolicy.load() }
        return (config.text, saved.selectionsJSON)
    }

    static func status(config: String) throws -> [ResourceStatus] {
        let resources = try AppGroup.directory().path
        let cache = try AppGroup.cacheDirectory().path
        return try decode("读取规则集状态") { scepter_resources(config, resources, cache, &$0) }
    }

    static func update(
        config: String, selections: String, tags: [String]?, all: Bool, cancel: OpaquePointer?
    ) throws -> ResourceReport {
        let resources = try AppGroup.directory().path
        let cache = try AppGroup.cacheDirectory().path
        let tagsJSON = try tags.map { String(decoding: try JSONEncoder().encode($0), as: UTF8.self) }
        return try decode("下载规则集") {
            scepter_update_resources(config, resources, cache, selections, tagsJSON, all ? 1 : 0, cancel, &$0)
        }
    }

    private static func decode<T: Decodable>(
        _ what: String, _ call: (inout UnsafeMutablePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    ) throws -> T {
        var detail: UnsafeMutablePointer<CChar>?
        guard let json = call(&detail) else { throw rustFailure(what, detail) }
        defer { scepter_string_free(json) }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try decoder.decode(T.self, from: Data(bytes: json, count: strlen(json)))
    }
}

/// 资源管理页和启动前补齐用的状态（所有窗口共用一份，由 TunnelController 持有）。
@MainActor
final class ResourceStore: ObservableObject {
    @Published private(set) var items: [ResourceStatus] = []
    @Published private(set) var loadError: String?
    /// 正在更新的 tag；全部更新时是所有的。
    @Published private(set) var updating: Set<String> = []
    @Published private(set) var lastReport: ResourceReport?
    /// `lastReport` 是什么时候得到的：它的 `rejected` 只说当时的候选，之后下载的新候选不算。
    private(set) var reportedAt: Date?
    @Published private(set) var updateError: String?
    /// 这次更新的取消句柄。
    private var cancel: OpaquePointer?

    var isUpdating: Bool { !updating.isEmpty }

    /// 重读状态（不联网）。
    func reload() async {
        let result = await withBackgroundTime { gate -> [ResourceStatus] in
            guard let (config, _) = try ResourceService.inputs(gate: gate) else { return [] }
            return try ResourceService.status(config: config)
        }
        switch result {
        case .success(let items):
            self.items = items
            loadError = nil
        case .failure(let error):
            loadError = error.localizedDescription
        }
    }

    /// 下载（只写候选版本），完了重读状态。同时只有一次更新；在进行中时返回 nil。
    /// `config` 是要用的配置文本（启动前补齐时传启动用的那一份），nil 时读现在的配置文件。
    /// 下载期间向系统要后台时间；用完时取消（内核之后不再取缓存目录的锁，尽快返回）。下载一结束就交还，不等重读状态。
    @discardableResult
    func update(tags: [String]?, all: Bool, config: String? = nil) async -> Result<ResourceReport, Error>? {
        guard !isUpdating else { return nil }
        updating = Set(tags ?? items.map(\.tag))
        if updating.isEmpty { updating = ["*"] }
        updateError = nil
        let handle = scepter_cancel_new()
        cancel = handle
        var id = UIApplication.shared.beginBackgroundTask(withName: "Scepter 规则集") {
            scepter_cancel_fire(handle)
        }
        defer {
            if id != .invalid { UIApplication.shared.endBackgroundTask(id) }
            cancel = nil
            scepter_cancel_free(handle)
            updating = []
        }
        guard id != .invalid else {
            let error = scepterError("系统没有给后台时间，稍后再试")
            updateError = error.localizedDescription
            return .failure(error)
        }
        // 句柄的地址传进后台任务（OpaquePointer 不是 Sendable）；调用结束前不会释放
        let raw = UInt(bitPattern: handle)
        let read = await withBackgroundTime { gate -> (config: String, selections: String)? in
            guard let inputs = try ResourceService.inputs(gate: gate) else { return nil }
            return (config ?? inputs.config, inputs.selections)
        }
        let result: Result<ResourceReport, Error>
        switch read {
        case .failure(let error):
            result = .failure(error)
        case .success(nil):
            result = .failure(scepterError("还没有导入配置"))
        case .success(let inputs?):
            result = await Task.detached {
                Result {
                    try ResourceService.update(
                        config: inputs.config, selections: inputs.selections, tags: tags, all: all,
                        cancel: OpaquePointer(bitPattern: raw)
                    )
                }
            }.value
        }
        // 内核已经放开锁、返回了：先交还后台时间，再重读状态
        UIApplication.shared.endBackgroundTask(id)
        id = .invalid
        switch result {
        case .success(let report):
            lastReport = report
            reportedAt = Date()
        case .failure(let error): updateError = error.localizedDescription
        }
        await reload()
        return result
    }

    /// 上次更新的检查说这份的候选换不上（而且候选还是那时的那份）。
    func isRejected(_ item: ResourceStatus) -> Bool {
        guard let report = lastReport, let reportedAt, let candidate = item.candidate,
              report.rejected.contains(item.tag) else { return false }
        return candidate.fetchedAt <= reportedAt
    }

    /// 取消正在进行的更新（已经下完的照样保留）。
    func cancelUpdate() {
        if let cancel { scepter_cancel_fire(cancel) }
    }
}
