import Foundation

/// 出站模式（docs/design/mode.md）：规则、全局、直连。原始值是内核认的名字。
enum OutboundMode: String, Codable, CaseIterable, Sendable {
    case rule, global, direct
}

/// 现在的模式和两个强制模式的目标（出站的 tag）：scepter_mode、scepter_config_mode 返回的 JSON。
struct ModeState: Codable, Equatable, Sendable {
    let mode: OutboundMode
    /// 全局模式交给的节点或分组。
    let global: String
    /// 直连模式交给的 direct 节点（配置里没有时是内核自己建的 `/direct`）。
    let direct: String

    /// `mode` 下普通转发交给谁；规则模式按规则，没有。
    func target(_ mode: OutboundMode) -> String? {
        switch mode {
        case .rule: nil
        case .global: global
        case .direct: direct
        }
    }
}

/// 用户显式选过的出站模式：App Group 里的 `mode.json`（一个 JSON 字符串）。没选过跟着配置的 `default-mode`。
/// 两个写入者和规则同分组选择（docs/design/mode.md 第 5 节）；只有一个值，直接覆盖，不用读改写。
enum SavedMode {
    static let file = "mode.json"

    /// 启动、预览用（见 `SavedFile.load`）。要在 `SharedLock` 里调用。
    static func load() -> (mode: OutboundMode?, problem: String?) {
        let loaded: (value: OutboundMode?, problem: String?) = SavedFile.load(file, what: "出站模式")
        return (loaded.value, loaded.problem)
    }

    /// 记下模式。`check` 在锁里、写之前调用，抛错就不写。
    static func commit(_ mode: OutboundMode, gate: LockGate? = nil, check: () throws -> Void = {}) throws {
        try SharedLock.run(gate: gate) {
            try check()
            try JSONEncoder().encode(mode).write(to: AppGroup.file(file), options: .atomic)
        }
    }
}
