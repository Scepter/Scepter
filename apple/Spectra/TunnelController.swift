import NetworkExtension
import SwiftUI

@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var status = NEVPNStatus.invalid
    @Published private(set) var busy = false
    @Published private(set) var actionError: String?
    @Published private(set) var disconnectError: String?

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

    private func observe(_ profile: NETunnelProviderManager?) {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        observer = nil
        errorLookup?.cancel()
        manager = profile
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
