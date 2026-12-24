import SwiftUI

/// 测什么：整个分组，或者它的一个直接成员。tag 按字节区分，理由同 `PolicyGroup.id`。
struct ProbeTarget: Hashable {
    let group: Data
    var member: Data?

    var command: TunnelCommand {
        .probe(group: String(decoding: group, as: UTF8.self), member: member.map { String(decoding: $0, as: UTF8.self) })
    }
}

/// 策略页显示的分组：内核给的 `GroupState` 加上显示用的派生值，纯值（docs/design/policy-ui.md 2.2）。
/// ID 用 tag 的 UTF-8 字节：tag 按字节区分，String 的 == 会把规范等价的两个 tag 当成一个（见 Groups.swift）。
struct PolicyGroup: Identifiable {
    let id: Data
    let name: String
    let type: PolicyGroupType
    let nodes: [PolicyNode]
    /// 流量现在走的直接成员；load-balance 轮流用成员，没有。
    let currentNode: PolicyNode?
    /// 没有当前节点时（load-balance）显示的状态。
    private let availability: PolicyStatus
    let probe: ProbeTarget
    let isTesting: Bool
    /// 这一份分组从哪来（哪一次运行，或者哪份配置的预览）。点选、测速带着它，列表换过就不执行
    /// （docs/design/app-ipc.md 3.2）。
    let origin: PolicySnapshot.Origin

    var status: PolicyStatus { currentNode?.status ?? availability }

    /// 按显示顺序算出要列出的分组。`includeHidden` 为 false 时 `ui.hidden` 的不列（它们在父分组里照常作为成员显示）。
    /// `probing` 是正在手动测速的（整组的只影响测速按钮，成员照旧显示内核发布的上一轮结果；单独测的成员自己转圈）。
    static func groups(
        from states: [GroupState], origin: PolicySnapshot.Origin, probing: [ProbeTarget: Int], includeHidden: Bool
    ) -> [PolicyGroup] {
        // 可用数按全部分组算：隐藏的 load-balance 作为成员时也要显示它的可用数
        let availability = Dictionary(
            states.map { (Data($0.tag.utf8), PolicyStatus.availability(of: $0.members)) },
            uniquingKeysWith: { first, _ in first }
        )
        return states.filter { includeHidden || !$0.isHidden }.map { state in
            let id = Data(state.tag.utf8)
            let type = PolicyGroupType(rawValue: state.type) ?? .select
            let nodes = state.members.map { member in
                let memberID = Data(member.tag.utf8)
                // 嵌套的 load-balance 和分组本身一样显示可用数，测速也测它那一组
                let isBalanced = member.type == PolicyGroupType.loadBalance.rawValue
                let probe = isBalanced ? ProbeTarget(group: memberID) : ProbeTarget(group: id, member: memberID)
                return PolicyNode(
                    id: memberID,
                    name: member.tag,
                    type: member.type,
                    status: isBalanced ? availability[memberID] ?? .untested : PolicyStatus(member),
                    probe: probe,
                    isTesting: probing[probe] != nil
                )
            }
            let probe = ProbeTarget(group: id)
            return PolicyGroup(
                id: id,
                name: state.tag,
                type: type,
                nodes: nodes,
                currentNode: type == .loadBalance ? nil : state.selected.flatMap { selected in
                    nodes.first { sameTag($0.name, selected) }
                },
                availability: availability[id] ?? .untested,
                probe: probe,
                isTesting: probing[probe] != nil,
                origin: origin
            )
        }
    }
}

struct PolicyNode: Identifiable {
    let id: Data
    let name: String
    /// 配置里的 type。
    let type: String
    let status: PolicyStatus
    let probe: ProbeTarget
    let isTesting: Bool

    /// 节点的协议，或者嵌套分组的种类。
    var typeName: String {
        if let group = PolicyGroupType(rawValue: type) { return group.title }
        switch type {
        case "direct": return "Direct"
        case "socks": return "SOCKS5"
        case "trojan": return "Trojan"
        case "vless": return "VLESS"
        default: return type
        }
    }
}

enum PolicyGroupType: String {
    case select = "selector"
    case urlTest = "url-test"
    case fallback
    case loadBalance = "load-balance"

    var title: String {
        switch self {
        case .select: "手动选择"
        case .urlTest: "自动测速"
        case .fallback: "自动回退"
        case .loadBalance: "负载均衡"
        }
    }
}

/// 成员或分组显示的状态。
enum PolicyStatus: Equatable {
    case untested
    case failed
    case delay(Int)
    /// load-balance 没有单一的延迟，显示可用的成员数。
    case available(Int)

    init(_ member: MemberState) {
        switch member.state {
        case "up": self = member.delayMs.map(PolicyStatus.delay) ?? .untested
        case "down": self = .failed
        default: self = .untested
        }
    }

    /// 没有任何测试结果（比如离线预览）时当作没测过，不说「0 可用」。
    static func availability(of members: [MemberState]) -> PolicyStatus {
        guard members.contains(where: { $0.state != "unknown" }) else { return .untested }
        return .available(members.count { $0.state == "up" })
    }

    /// 没测过时不显示。
    var text: String? {
        switch self {
        case .untested: nil
        case .failed: "失败"
        case .delay(let ms): "\(ms) ms"
        case .available(let count): "\(count) 可用"
        }
    }

    var color: Color {
        switch self {
        case .untested, .available: .secondary
        case .failed: .red
        case .delay(let ms) where ms < 200: .green
        case .delay(let ms) where ms < 500: .orange
        case .delay: .red
        }
    }
}
