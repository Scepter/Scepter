import Foundation

// 分组和成员的 tag 按字节比较，不用 String 的 ==：Swift 按 Unicode 规范等价比较，
// 预组合的 "é" 和 "e" 加组合重音相等，而内核把它们当成两个不同的 tag。

/// 两个 tag 是不是同一个（逐字节相同）。
func sameTag(_ a: String, _ b: String) -> Bool {
    a.utf8.elementsEqual(b.utf8)
}

/// 一个分组的状态：隧道运行时对应 spectra_groups 返回的 JSON；没运行时由 spectra_config_groups 的预览转换过来
/// （成员都是 unknown，见 Spectra/GroupPreview.swift）。
struct GroupState: Codable, Equatable {
    let tag: String
    /// selector、url-test、fallback 或 load-balance。只有 selector 能手动切换。
    let type: String
    let members: [MemberState]
    /// 选中的直接成员。离线预览里自动分组没有（没有测试结果，不算选择）。
    var selected: String?
}

/// 分组的一个直接成员，健康状态按这个分组的测试条件。
struct MemberState: Codable, Equatable {
    let tag: String
    /// 配置里的 type：节点是协议（direct、socks、trojan），分组是分组的种类。
    let type: String
    /// up、down 或 unknown（没测过、结果过期了）。
    let state: String
    let delayMs: Int?
    let error: String?

    enum CodingKeys: String, CodingKey {
        case tag, type, state, error
        case delayMs = "delay_ms"
    }
}

/// App 经 sendProviderMessage 发给扩展的命令。
enum TunnelRequest: Codable {
    case groups
    case select(group: String, member: String)
    /// 测一轮分组，测完（或者中断）才回复；结果之后用 .groups 读。
    case probe(group: String)
}

/// 扩展的回复。
struct TunnelResponse: Codable {
    /// `.groups` 的结果。
    var groups: [GroupState]?
    /// `.select` 成功后生效的选择。
    var selected: SavedSelection?
    var error: String?
    /// 这一轮已经切换，但没能保存。
    var saveError: String?
}

/// 用户切换过的一个分组。
struct SavedSelection: Codable, Equatable {
    let group: String
    var member: String
}

/// 用户切换过的分组选择。两个写入者：隧道运行时扩展在切换成功后写，没运行时 App 写（离线预选）。
/// 只记用户显式切换过的分组：没切换过的跟着配置里的 default 走（docs/design/groups.md 第 7 节）。
/// 存成数组而不是字典：字典的键按 String 的 == 合并，规范等价的两个分组会互相覆盖。
enum SavedSelections {
    static let file = "selections.json"

    /// 严格地读：文件不存在是空数组；读到了但格式不对返回原因（选择当作空数组）；读不出来（权限、I/O）抛错。
    /// 要在 `SharedLock` 里调用。
    static func read() throws -> (selections: [SavedSelection], problem: String?) {
        let data: Data
        do {
            data = try Data(contentsOf: AppGroup.file(file))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return ([], nil)
        }
        do {
            return (try JSONDecoder().decode([SavedSelection].self, from: data), nil)
        } catch {
            return ([], "保存的分组选择格式不对，忽略：\(error.localizedDescription)")
        }
    }

    /// 启动、预览用：什么问题都当作没有，并说明原因，不影响启动。要在 `SharedLock` 里调用。
    static func load() -> (selections: [SavedSelection], problem: String?) {
        do {
            return try read()
        } catch {
            return ([], "读取保存的分组选择失败，忽略：\(error.localizedDescription)")
        }
    }

    /// 记下一个选择：持锁重读最新的文件，只改这一个分组，原子写回。另一个进程同时改别的分组不会丢。
    /// `check` 在锁里、读文件之前调用，抛错就不写。文件读不出来时不写（不把读不到的当成空表覆盖）；
    /// 格式坏了的从空数组重建。
    static func commit(
        group: String, member: String, gate: LockGate? = nil, check: () throws -> Void = {}
    ) throws {
        try SharedLock.run(gate: gate) {
            try check()
            var selections = try read().selections
            set(&selections, group: group, member: member)
            try JSONEncoder().encode(selections).write(to: AppGroup.file(file), options: .atomic)
        }
    }

    /// 同一个分组（字节相同）只留一项：旧文件里出现多次的（后面的生效）在这里合成一项。
    private static func set(_ selections: inout [SavedSelection], group: String, member: String) {
        selections.removeAll { sameTag($0.group, group) }
        selections.append(SavedSelection(group: group, member: member))
    }

    /// 交给 spectra_start、spectra_config_groups 的 JSON 对象 {"分组": "成员"}。逐项编码，不经过 Swift 的字典。
    /// 同一个分组出现多次时，内核取后面的。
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
