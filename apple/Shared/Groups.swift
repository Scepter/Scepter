import Foundation

// 分组和成员的 tag 按字节比较，不用 String 的 ==：Swift 按 Unicode 规范等价比较，
// 预组合的 "é" 和 "e" 加组合重音相等，而内核把它们当成两个不同的 tag。

/// 两个 tag 是不是同一个（逐字节相同）。
func sameTag(_ a: String, _ b: String) -> Bool {
    a.utf8.elementsEqual(b.utf8)
}

/// 内核里一个分组的状态，对应 spectra_groups 返回的 JSON。
struct GroupState: Codable, Equatable {
    let tag: String
    /// selector、url-test 或 fallback。只有 selector 能手动切换。
    let type: String
    let members: [MemberState]
    var selected: String
}

/// 分组的一个直接成员，健康状态按这个分组的测试条件。
struct MemberState: Codable, Equatable {
    let tag: String
    /// up、down 或 unknown（没测过、结果过期了）。
    let state: String
    let delayMs: Int?
    let error: String?

    enum CodingKeys: String, CodingKey {
        case tag, state, error
        case delayMs = "delay_ms"
    }
}

/// App 经 sendProviderMessage 发给扩展的命令。
enum TunnelRequest: Codable {
    case groups
    case select(group: String, member: String)
    /// 立即测一个分组，结果之后用 .groups 读。
    case probe(group: String)
}

/// 扩展的回复。
struct TunnelResponse: Codable {
    /// `.groups` 的结果。
    var groups: [GroupState]?
    /// `.select` 成功后生效的选择。
    var selected: SavedSelection?
    var error: String?
    /// 切换已经生效，但没能保存（重启后会恢复成原来的）。
    var saveError: String?
}

/// 用户切换过的一个分组。
struct SavedSelection: Codable, Equatable {
    let group: String
    var member: String
}

/// 用户切换过的分组选择，扩展是唯一的写入者。
/// 只记用户显式切换过的分组：没切换过的跟着配置里的 default 走（docs/design/groups.md 第 7 节）。
/// 存成数组而不是字典：字典的键按 String 的 == 合并，规范等价的两个分组会互相覆盖。
enum SavedSelections {
    static let file = "selections.json"

    /// 读不出来或者格式不对时当作没有，并说明原因，不影响启动。
    static func load() -> (selections: [SavedSelection], problem: String?) {
        do {
            let url = try AppGroup.file(file)
            guard FileManager.default.fileExists(atPath: url.path) else { return ([], nil) }
            let data = try Data(contentsOf: url)
            return (try JSONDecoder().decode([SavedSelection].self, from: data), nil)
        } catch {
            return ([], "读取保存的分组选择失败，忽略：\(error.localizedDescription)")
        }
    }

    static func save(_ selections: [SavedSelection]) throws {
        try JSONEncoder().encode(selections).write(to: AppGroup.file(file), options: .atomic)
    }

    static func set(_ selections: inout [SavedSelection], group: String, member: String) {
        if let i = selections.firstIndex(where: { sameTag($0.group, group) }) {
            selections[i].member = member
        } else {
            selections.append(SavedSelection(group: group, member: member))
        }
    }

    /// 交给 spectra_start 的 JSON 对象 {"分组": "成员"}。逐项编码，不经过 Swift 的字典。
    static func json(_ selections: [SavedSelection]) -> String {
        let encoder = JSONEncoder()
        let pairs = selections.compactMap { item -> String? in
            guard let key = try? encoder.encode(item.group), let value = try? encoder.encode(item.member)
            else { return nil }
            return String(decoding: key, as: UTF8.self) + ":" + String(decoding: value, as: UTF8.self)
        }
        return "{" + pairs.joined(separator: ",") + "}"
    }
}
