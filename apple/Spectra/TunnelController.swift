import NetworkExtension
import SwiftUI

@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var status = NEVPNStatus.invalid
    @Published private(set) var busy = false
    @Published private(set) var actionError: String?
    @Published private(set) var disconnectError: String?
    /// 内核里的分组，只在隧道连上时有。
    @Published private(set) var groups: [GroupState] = []
    @Published private(set) var groupError: String?
    /// 连接换了一轮（断开、换了配置）就加一，之前发出的请求迟到的回复不再采用。
    private var generation = 0
    /// 发给扩展的请求一个接一个地发，回复按顺序处理，旧的快照不会盖过新的选择。
    private var requests: Task<Void, Never>?

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var errorLookup: Task<Void, Never>?

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        errorLookup?.cancel()
    }

    private func savedManager() async throws -> NETunnelProviderManager? {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        return managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AppGroup.providerID
        }
    }

    func reload() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            observe(try await savedManager())
        } catch {
            actionError = error.localizedDescription
        }
    }

    func start() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        actionError = nil
        disconnectError = nil
        errorLookup?.cancel()
        do {
            let profile = try await savedManager() ?? NETunnelProviderManager()
            switch profile.connection.status {
            case .invalid, .disconnected:
                break
            default:
                observe(profile)
                return
            }
            let proto = (profile.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = AppGroup.providerID
            proto.serverAddress = "Spectra"
            proto.includeAllNetworks = false
            profile.protocolConfiguration = proto
            profile.localizedDescription = "Spectra"
            profile.isEnabled = true
            try await profile.saveToPreferences()
            try await profile.loadFromPreferences()
            observe(profile)
            try profile.connection.startVPNTunnel()
            statusChanged(profile.connection)
        } catch {
            actionError = error.localizedDescription
            if let connection = manager?.connection { fetchDisconnectError(connection) }
        }
    }

    func stop() {
        guard let connection = manager?.connection else { return }
        actionError = nil
        connection.stopVPNTunnel()
        statusChanged(connection)
    }

    /// 从扩展读一次分组状态。
    func refreshGroups() async {
        await send(.groups)
    }

    func select(group: String, member: String) async {
        await send(.select(group: group, member: member))
    }

    /// 测速放进队列就返回，结果要过一会儿才有：隔几秒读几次。
    /// 测速放进队列就返回，结果要过一会儿才有（默认 timeout 5 秒，还可能排队）：受理后隔一会儿读一次，
    /// 读十几秒。连接换了一轮就不读了。
    func probe(group: String) async {
        let round = generation
        guard await send(.probe(group: group)) else { return }
        for _ in 0..<8 {
            try? await Task.sleep(for: .milliseconds(1500))
            guard round == generation else { return }
            await refreshGroups()
        }
    }

    /// 扩展受理了（没有报错）返回 true。
    @discardableResult
    private func send(_ request: TunnelRequest) async -> Bool {
        let previous = requests
        let round = generation
        let task = Task { [weak self] () -> Bool in
            await previous?.value
            return await self?.perform(request, round: round) ?? false
        }
        requests = Task { _ = await task.value }
        return await task.value
    }

    private func perform(_ request: TunnelRequest, round: Int) async -> Bool {
        guard round == generation, status == .connected,
              let session = manager?.connection as? NETunnelProviderSession else { return false }
        // 等回复期间连接可能已经换了一轮
        let current = { [weak self] in
            guard let self else { return false }
            return round == self.generation && self.status == .connected && self.manager?.connection === session
        }
        do {
            let message = try JSONEncoder().encode(request)
            let reply: Data? = try await withCheckedThrowingContinuation { continuation in
                do {
                    try session.sendProviderMessage(message) { continuation.resume(returning: $0) }
                } catch {
                    continuation.resume(throwing: error)
                }
            }
            guard current() else { return false }
            guard let reply else { throw spectraError("扩展没有回复") }
            let response = try JSONDecoder().decode(TunnelResponse.self, from: reply)
            if let groups = response.groups { self.groups = groups }
            if let selected = response.selected,
               let i = groups.firstIndex(where: { sameTag($0.tag, selected.group) }) {
                groups[i].selected = selected.member
            }
            // 读状态（.groups）没出错时不清掉之前操作的错误，比如测速后的自动刷新
            if case .groups = request, response.error == nil {
                return true
            }
            groupError = response.error ?? response.saveError
            return response.error == nil
        } catch {
            guard current() else { return false }
            groupError = error.localizedDescription
            return false
        }
    }

    /// 连接换了一轮：清掉上一轮的分组，丢掉还没回来的回复。
    private func resetGroups() {
        generation += 1
        groups = []
        groupError = nil
        // 上一轮还没回来的请求不再排在新一轮前面
        requests = nil
    }

    private func observe(_ profile: NETunnelProviderManager?) {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        observer = nil
        errorLookup?.cancel()
        manager = profile
        resetGroups()
        guard let connection = profile?.connection else {
            status = .invalid
            disconnectError = nil
            return
        }
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: connection, queue: .main
        ) { [weak self] note in
            guard let changed = note.object as? NEVPNConnection else { return }
            Task { @MainActor in
                guard let self, self.manager?.connection === changed else { return }
                self.statusChanged(changed)
            }
        }
        statusChanged(connection)
    }

    private func statusChanged(_ connection: NEVPNConnection) {
        status = connection.status
        if status == .connected {
            if groups.isEmpty { Task { await refreshGroups() } }
        } else {
            resetGroups()
        }
        if status == .disconnected || status == .invalid {
            fetchDisconnectError(connection)
        } else {
            errorLookup?.cancel()
            disconnectError = nil
        }
    }

    private func fetchDisconnectError(_ connection: NEVPNConnection) {
        errorLookup?.cancel()
        errorLookup = Task { [weak self] in
            let message: String?
            do {
                try await connection.fetchLastDisconnectError()
                message = nil
            } catch {
                message = error.localizedDescription
            }
            guard !Task.isCancelled, self?.manager?.connection === connection else { return }
            self?.disconnectError = message
        }
    }
}

extension NEVPNStatus {
    var displayName: String {
        switch self {
        case .invalid:       return "无有效 VPN 配置"
        case .disconnected:  return "已断开"
        case .connecting:    return "连接中"
        case .connected:     return "已连接"
        case .reasserting:   return "重新连接中"
        case .disconnecting: return "正在断开"
        @unknown default:    return "未知（\(rawValue)）"
        }
    }
}
