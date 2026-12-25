import Foundation

/// 一份远程规则集的状态。内核在运行时来自扩展（`scepter_rule_sets`），没在运行时来自磁盘（`scepter_inputs_rule_sets`）。
struct RuleSetState: Codable, Equatable, Identifiable, Sendable {
    let tag: String
    /// 去掉了查询串。
    let url: String
    /// 多久更新一次。
    let interval: TimeInterval
    let detour: String?
    /// 原文多少字节、多少个能用的条目。还没下载过是 nil。
    let size: UInt64?
    let entries: Int?
    /// 上次确认内容是最新的时间。
    let checkedAt: Date?
    /// 下次自动更新。隧道没在运行时没有人更新，是 nil。
    let nextAt: Date?
    var updating: Bool
    /// 上一次更新失败的原因。失败时原来的内容照样在用。
    let error: String?

    /// tag 按 UTF-8 字节区分（见 `sameTag`）。
    var id: Data { Data(tag.utf8) }

    enum CodingKeys: String, CodingKey {
        case tag, url, interval, detour, size, entries, updating, error
        case checkedAt = "checked_at"
        case nextAt = "next_at"
    }

    /// 解内核给的 JSON（时间是 Unix 秒）。
    static func decode(_ json: UnsafePointer<CChar>) throws -> [RuleSetState] {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try decoder.decode([RuleSetState].self, from: Data(bytes: json, count: strlen(json)))
    }
}
