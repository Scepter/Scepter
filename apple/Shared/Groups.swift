import Foundation

// 分组和成员的 tag 按字节比较，不用 String 的 ==：Swift 按 Unicode 规范等价比较，
// 预组合的 "é" 和 "e" 加组合重音相等，而内核把它们当成两个不同的 tag。

/// 两个 tag 是不是同一个（逐字节相同）。
func sameTag(_ a: String, _ b: String) -> Bool {
    a.utf8.elementsEqual(b.utf8)
}

/// 一个分组的状态：隧道运行时对应 scepter_groups 返回的 JSON；没运行时由 scepter_preview 的预览转换过来
/// （成员都是 unknown，见 Scepter/GroupPreview.swift）。
struct GroupState: Codable, Equatable, Sendable {
    let tag: String
    /// selector、url-test、fallback 或 load-balance。只有 selector 能手动切换。
    let type: String
    let members: [MemberState]
    /// 选中的直接成员。离线预览里自动分组没有（没有测试结果，不算选择）。
    var selected: String?
    /// 配置里给界面用的设置，配置里没写就是 nil。
    let ui: GroupUI?

    /// 策略页不单独列出这个分组（它照样是别的分组的成员）。
    var isHidden: Bool { ui?.hidden ?? false }
}

/// 分组的 `ui`（docs/design/groups.md 2.1）。
struct GroupUI: Codable, Equatable, Sendable {
    let hidden: Bool
}

/// 分组的一个直接成员，健康状态按这个分组的测试条件。
struct MemberState: Codable, Equatable, Sendable {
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
