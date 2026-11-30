import SwiftUI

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
    let isTesting: Bool
    /// 这一份分组从哪来（哪一次运行，或者哪份配置的预览）。点选、测速带着它，列表换过就不执行
    /// （docs/design/app-ipc.md 3.2）。
    let origin: PolicySnapshot.Origin

    var status: PolicyStatus { currentNode?.status ?? availability }

    /// 按显示顺序算出所有分组。`probes` 是手动测速的分组：测着、中断时不显示内核的旧结果。
    static func groups(from states: [GroupState], origin: PolicySnapshot.Origin, probes: [Data: ProbePhase]) -> [PolicyGroup] {
        let availability = Dictionary(
            states.map { state in
                let id = Data(state.tag.utf8)
                return (id, probes[id] == nil ? PolicyStatus.availability(of: state.members) : .untested)
            },
            uniquingKeysWith: { first, _ in first }
        )
        return states.map { state in
            let id = Data(state.tag.utf8)
            let type = PolicyGroupType(rawValue: state.type) ?? .select
            let nodes = state.members.map { member in
                let memberID = Data(member.tag.utf8)
                let status: PolicyStatus
                if probes[id] != nil {
                    status = .untested
                } else if member.type == PolicyGroupType.loadBalance.rawValue {
                    // 嵌套的 load-balance 和分组本身一样显示可用数
                    status = availability[memberID] ?? .untested
                } else {
                    status = PolicyStatus(member)
                }
                return PolicyNode(id: memberID, name: member.tag, type: member.type, status: status)
            }
            return PolicyGroup(
                id: id,
                name: state.tag,
                type: type,
                nodes: nodes,
                currentNode: type == .loadBalance ? nil : state.selected.flatMap { selected in
                    nodes.first { sameTag($0.name, selected) }
                },
                availability: availability[id] ?? .untested,
                isTesting: probes[id].map { if case .loading = $0 { true } else { false } } ?? false,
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

    /// 节点的协议，或者嵌套分组的种类。
    var typeName: String {
        if let group = PolicyGroupType(rawValue: type) { return group.title }
        switch type {
        case "direct": return "Direct"
        case "socks": return "SOCKS5"
        case "trojan": return "Trojan"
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
