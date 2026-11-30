import NetworkExtension
import SwiftUI

@MainActor
final class TunnelController: ObservableObject {
    /// 显示的分组从哪来（docs/design/groups.md 7.1）。
    enum GroupSource {
        /// 隧道没运行：内核从配置和保存的选择算出的启动时的状态，不测速。
        case preview
        /// 扩展里运行中的内核。
        case live
    }

    @Published private(set) var status = NEVPNStatus.invalid
    @Published private(set) var busy = false
    @Published private(set) var actionError: String?
    @Published private(set) var disconnectError: String?
    /// 导入的配置文件（所有窗口共用一份，和分组一起更新）。
    @Published private(set) var config: ConfigurationFile?
    @Published private(set) var configError: String?
    /// 隧道运行时导入了新配置：分组仍显示扩展正在用的，新配置下次启动使用。
    @Published private(set) var importedWhileRunning = false
    @Published private(set) var groups: [GroupState] = [] {
        didSet { if !sameStructure(oldValue, groups) { groupsVersion += 1 } }
    }
    @Published private(set) var groupSource = GroupSource.preview {
        didSet { if oldValue != groupSource { groupsVersion += 1 } }
    }
    /// 分组的结构（分组、种类、成员）、来源或预览的配置变了就加一；选中项、健康状态变了不算。
    /// 点击带着渲染这一行时的版本，对不上就不执行：旧的行（另一个窗口换了配置、换了来源）上的点击
    /// 不能被当成新列表上的操作。
    @Published private(set) var groupsVersion = 0
    @Published private(set) var groupError: String?
    /// 手动测速的分组（tag 的 UTF-8 字节，见 PolicyGroup）的显示状态，没有的正常显示（docs/design/policy-ui.md 2.4）。
    @Published private(set) var probes: [Data: ProbePhase] = [:]
    /// 每次测速的编号：迟到的回复只认自己那一次。
    private var probeToken = 0
    /// 读到过 VPN 配置（或者确认没有）。之前状态未知：显示预览，但不能预选。
    @Published private(set) var loaded = false
    /// 这一轮 connected 已经从扩展读到过分组。之前显示的是旧的，不能切换。
    @Published private(set) var liveLoaded = false
    /// 状态变一次就加一，之前发出的请求迟到的结果不再采用。
    private var generation = 0
    /// 发给扩展的请求一个接一个地发，回复按顺序处理，旧的快照不会盖过新的选择。换一轮就丢掉。
    private var requests: Task<Void, Never>?
    /// 离线预选按点击的顺序一个接一个地写（连点 B、C，最后是 C）。**不随换一轮丢掉**：
    /// 启动要等已经受理的都写完，否则扩展可能先读到旧的选择。
    private var commits: Task<Void, Never>?
    /// 预览的请求序号：只采用最后一次的结果。
    private var previewRequest = 0
    /// 当前预览所用配置的摘要。
    private var previewDigest: Data? {
        didSet { if oldValue != previewDigest { groupsVersion += 1 } }
    }
    /// 这一轮 connected 时看到的连接时间：重新读 VPN 配置时用它判断还是不是同一次连接。
    private var sessionDate: Date?
    /// 导入配置按顺序一个接一个地做，启动等它们完成（否则扩展可能先读到旧的配置）。
    /// 结果是最后一次导入成不成功。
    private var imports: Task<Bool, Never>?
    /// 离线的"一段"：每离开一次离线状态（开始连接）就加一。离线预选带着点击时的这一段，
    /// 轮到它时已经离开过就放弃：否则一次完整的连接、在线切换、断开之后，排着的旧点击会盖掉在线的新选择。
    private var offlineEpoch = 0
    /// 离线预选保存失败的：（分组，当时的配置摘要）。同一个分组、同一份配置保存成功才去掉。
    /// 启动时对得上磁盘上现在的配置的，先报错、不启动。
    private var failedCommits: [(group: String, digest: Data)] = []
    /// 上一次从扩展读分组失败（groupError 是读取的错误）：之后读成功时清掉。
    private var readFailed = false

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var errorLookup: Task<Void, Never>?

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        errorLookup?.cancel()
    }

    /// 隧道没在运行（也没在连接、断开），显示预览。
    var offline: Bool { status == .invalid || status == .disconnected }

    /// 现在能不能切换 selector。
    var canSelect: Bool {
        guard !busy else { return false }
        switch groupSource {
        case .preview: return loaded && offline && previewDigest != nil
        case .live: return status == .connected && liveLoaded
        }
    }

    /// 现在能不能测速：只在运行时有，App 自己不拨号（docs/design/groups.md 7.1）。
    var canProbe: Bool { groupSource == .live && status == .connected && liveLoaded }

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
            loaded = true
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
        // 等已经受理的导入、预选都写完。还有没保存成功的就先报错，不带着旧的选择启动；再按一次才启动
        if let imported = await imports?.value, !imported {
            // 只拦一次：再按就用现在的配置启动
            imports = nil
            actionError = "导入配置失败，这次没有启动；再按一次用现在的配置启动"
            return
        }
        await commits?.value
        var failed: [String] = []
        if !failedCommits.isEmpty {
            let digest: Data?
            do {
                digest = try GroupPreview.currentDigest()
            } catch {
                actionError = "读不出配置文件，没有启动：\(error.localizedDescription)"
                return
            }
            failed = failedCommits.filter { $0.digest == digest }.map(\.group)
            failedCommits.removeAll { $0.digest == digest }
        }
        if !failed.isEmpty {
            actionError = "分组 \(failed.joined(separator: "、")) 的选择没能保存，这次没有启动；再按一次照原来的选择启动"
            return
        }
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

    /// 重读分组：运行时从扩展读，没运行时重新预览。
    func refresh() async {
        if offline {
            await refreshPreview()
        } else {
            await refreshGroups()
        }
    }

    /// 重读配置文件（打开、回到前台、导入后、手动）：没运行时也重新预览；运行中仍显示扩展正在用的分组。
    func loadConfig() {
        do {
            config = try ConfigurationFile.current()
            configError = nil
        } catch {
            config = nil
            configError = error.localizedDescription
        }
        if offline { Task { await refreshPreview() } }
    }

    /// 导入配置，排在之前的导入后面。
    func importConfig(_ url: URL) async {
        let previous = imports
        let task = Task { [weak self] () -> Bool in
            _ = await previous?.value
            do {
                try await ConfigurationFile.importFile(url)
                guard let self else { return true }
                self.importedWhileRunning = !self.offline
                self.loadConfig()
                return true
            } catch {
                self?.configError = error.localizedDescription
                return false
            }
        }
        imports = task
        _ = await task.value
    }

    /// 从扩展读一次分组状态。
    func refreshGroups() async {
        await send(.groups)
    }

    /// 切换 selector。在点击时（同步）取定分组、来源、这一轮和预览的摘要：分组按 tag（字节相同）从现在显示的
    /// 列表里找，和摘要属于同一份预览，配置换了的话锁里核对摘要时就会放弃。
    func select(group tag: String, member: String, version: Int) {
        guard canSelect, version == groupsVersion, let group = groups.first(where: { sameTag($0.tag, tag) }),
              group.members.contains(where: { sameTag($0.tag, member) }) else { return }
        switch groupSource {
        case .live:
            let round = generation
            // 回复只带这个分组的选择；再读一次，父分组的延迟、自动选择跟上
            Task {
                if await send(.select(group: group.tag, member: member), round: round) {
                    await send(.groups, round: round)
                }
            }
        case .preview:
            guard let digest = previewDigest else { return }
            let epoch = offlineEpoch
            let previous = commits
            commits = Task { [weak self] in
                await previous?.value
                await self?.commit(group: group, member: member, digest: digest, epoch: epoch)
            }
        }
    }

    /// 写一个离线预选。点击之后离开过离线状态（比如从系统设置启动了）就放弃：迟到的离线点击不能变成在线的选择，
    /// 也不能盖掉在线时的新选择。
    private func commit(group: GroupState, member: String, digest: Data, epoch: Int) async {
        guard offline, epoch == offlineEpoch else { return }
        let result = await withBackgroundTime { gate in
            try GroupPreview.commit(group: group, member: member, digest: digest, gate: gate)
        }
        let key = { (failed: (group: String, digest: Data)) in
            sameTag(failed.group, group.tag) && failed.digest == digest
        }
        let current = offline && epoch == offlineEpoch
        switch result {
        case .success:
            failedCommits.removeAll(where: key)
            if current { groupError = nil }
            await refreshPreview()
        case .failure(let error as GroupPreview.ConfigChanged):
            // 没写：配置换了，这次点击不算数，也不改之前的失败记录
            if current { groupError = error.localizedDescription }
            await refreshPreview(keepingError: true)
        case .failure(let error):
            // 读写文件失败：保留现在的预览（重读也可能失败，失败时会显示默认项，看起来像选择丢了）
            if !failedCommits.contains(where: key) { failedCommits.append((group.tag, digest)) }
            if current { groupError = error.localizedDescription }
        }
    }

    /// 测一轮分组（docs/design/policy-ui.md 2.4）。`version` 是渲染这个按钮时的 `groupsVersion`。
    /// 测速请求排在之前点的切换后面发出（否则可能测到切换前的节点），发出去就放行后面的请求：
    /// 扩展等内核测完才回复，一轮要几秒到几十秒，不能挡住切换。
    /// 测着时成员都转圈；中断、出错时这个分组显示为空，直到它下次测完。只在运行时有。
    func probe(group: String, version: Int) {
        let id = Data(group.utf8)
        guard canProbe, version == groupsVersion else { return }
        if case .loading = probes[id] { return }
        probeToken += 1
        let token = probeToken
        let round = generation
        probes[id] = .loading(token)
        // 换了一轮（已经改成 .cleared）、或者已经是别的一次测速了：不再动它
        let current = { [weak self] in self?.generation == round && self?.probes[id] == .loading(token) }
        let finish = { [weak self] (ok: Bool) in
            if current() { self?.probes[id] = ok ? nil : .cleared }
        }
        let previous = requests
        requests = Task { [weak self] in
            await previous?.value
            guard current() else { return }
            do {
                try self?.post(.probe(group: group)) { result in
                    Task { @MainActor [weak self] in
                        guard let self, current() else { return }
                        // 测完：经请求队列读一次分组，不用测速时的快照，免得盖掉期间的切换
                        guard case .success(let response) = result, response.error == nil else { return finish(false) }
                        finish(await self.send(.groups, round: round))
                    }
                }
            } catch {
                finish(false)
            }
        }
    }

    /// 扩展受理了（没有报错）返回 true。`round` 是发起时的那一轮，轮到它时换了一轮就不发。
    @discardableResult
    private func send(_ request: TunnelRequest, round: Int? = nil) async -> Bool {
        let previous = requests
        let round = round ?? generation
        let task = Task { [weak self] () -> Bool in
            await previous?.value
            return await self?.perform(request, round: round) ?? false
        }
        requests = Task { _ = await task.value }
        return await task.value
    }

    /// 发一个请求给扩展，等它回复。扩展没回复（比如退出了）时抛错。
    private func message(_ request: TunnelRequest) async throws -> TunnelResponse {
        try await withCheckedThrowingContinuation { continuation in
            do {
                try post(request) { continuation.resume(with: $0) }
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    /// 把请求发给扩展，回复到了调 `reply`（不在主线程）。发不出去时抛错，`reply` 不调。
    private func post(_ request: TunnelRequest, reply: @escaping (Result<TunnelResponse, Error>) -> Void) throws {
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else {
            throw spectraError("隧道没有在运行")
        }
        try session.sendProviderMessage(try JSONEncoder().encode(request)) { data in
            reply(Result {
                guard let data else { throw spectraError("扩展没有回复") }
                return try JSONDecoder().decode(TunnelResponse.self, from: data)
            })
        }
    }

    private func perform(_ request: TunnelRequest, round: Int) async -> Bool {
        guard round == generation else { return false }
        // 等回复期间连接可能已经换了一轮（同一次连接重新读了 VPN 配置不算，见 observe）
        let current = { [weak self] in
            guard let self else { return false }
            return round == self.generation && self.status == .connected
                && self.manager?.connection.connectedDate == self.sessionDate
        }
        do {
            let response = try await message(request)
            guard current() else { return false }
            if case .groups = request, response.error == nil, response.groups == nil {
                throw spectraError("扩展的回复里没有分组")
            }
            if let groups = response.groups {
                // 这一轮第一次读到：上一轮留下的测速遮罩（见 newRound）不用了
                if !liveLoaded { probes = [:] }
                self.groups = groups
                groupSource = .live
                liveLoaded = true
                previewDigest = nil
            }
            if groupSource == .live, let selected = response.selected,
               let i = groups.firstIndex(where: { sameTag($0.tag, selected.group) }) {
                groups[i].selected = selected.member
            }
            let isRead: Bool
            if case .groups = request { isRead = true } else { isRead = false }
            // 读状态（.groups）成功时只清掉上一次读取的错误，不清掉之前操作的错误（比如测速后的自动刷新）
            if isRead, response.error == nil {
                if readFailed { groupError = nil }
                readFailed = false
                return true
            }
            groupError = response.error ?? response.saveError
            readFailed = isRead
            return response.error == nil
        } catch {
            guard current() else { return false }
            groupError = error.localizedDescription
            if case .groups = request { readFailed = true } else { readFailed = false }
            return false
        }
    }

    /// 重新预览。`keepingError`：保留刚才预选的错误（预览本身出错时仍然换成预览的错误）。
    private func refreshPreview(keepingError: Bool = false) async {
        previewRequest += 1
        let request = previewRequest
        let round = generation
        let result = await withBackgroundTime { gate in try GroupPreview.compute(gate: gate) }
        // 期间状态变了、或者又有更新的预览请求，这份就过时了
        guard request == previewRequest, round == generation, offline else { return }
        groupSource = .preview
        probes = [:]
        switch result {
        case .success(let snapshot):
            groups = snapshot.groups
            previewDigest = snapshot.digest
            if !keepingError { groupError = snapshot.problem }
        case .failure(let error):
            groups = []
            previewDigest = nil
            groupError = error.localizedDescription
        }
    }

    /// 换了一轮：之前的请求迟到的结果不再采用。分组先留着（只读），等新的数据来了再换。
    /// 离线预选的队列不丢（见 `commits`）。
    private func newRound() {
        generation += 1
        liveLoaded = false
        // 上一轮的测速不再转圈，显示为空，直到新一轮的分组（或者预览）换掉旧的
        probes = probes.mapValues { _ in .cleared }
        // 上一轮还没发出的请求不再排在新一轮前面（它们会因为 generation 变了而放弃）
        requests = nil
    }

    private func observe(_ profile: NETunnelProviderManager?) {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        observer = nil
        errorLookup?.cancel()
        // 重新读 VPN 配置（回到前台、开新窗口）拿到的是新对象，但可能还是同一次连接：状态和连上的时间都没变时
        // 不算新的一轮，排着的请求照常发
        let sameSession = manager != nil && profile?.connection.status == status
            && profile?.connection.connectedDate == sessionDate
        manager = profile
        guard let connection = profile?.connection else {
            newRound()
            status = .invalid
            disconnectError = nil
            Task { await refreshPreview() }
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
        if sameSession {
            statusChanged(connection)
            if status == .connected { Task { await refreshGroups() } }
        } else {
            newRound()
            statusChanged(connection, force: true)
        }
    }

    /// `force`：换了连接对象，即使状态一样也算新的一轮。
    private func statusChanged(_ connection: NEVPNConnection, force: Bool = false) {
        let previous = status
        let wasOffline = offline
        status = connection.status
        if wasOffline && !offline { offlineEpoch += 1 }
        // 记下这一轮看到的连接时间（不是连接对象此刻的：挂起期间重连过的话，旧对象也会更新）
        if status != previous || force { sessionDate = connection.connectedDate }
        if offline { importedWhileRunning = false }
        if status != previous && !force { newRound() }
        if status != previous || force {
            switch status {
            case .connected:
                // 每进入一次 connected 都从扩展重读
                Task { await refreshGroups() }
            case .invalid, .disconnected:
                Task { await refreshPreview() }
            default:
                break
            }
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

/// 两份分组列表的结构（分组、种类、成员和成员的种类，tag 按字节比较）是否相同，不看选中项和健康状态。
private func sameStructure(_ a: [GroupState], _ b: [GroupState]) -> Bool {
    a.count == b.count && zip(a, b).allSatisfy { x, y in
        sameTag(x.tag, y.tag) && x.type == y.type && x.members.count == y.members.count
            && zip(x.members, y.members).allSatisfy { sameTag($0.tag, $1.tag) && $0.type == $1.type }
    }
}

/// 手动测速时一个分组怎么显示。
enum ProbePhase: Equatable {
    /// 正在测（编号是哪一次）：成员都转圈，不显示旧结果。
    case loading(Int)
    /// 测速中断或者出错：成员和分组都不显示结果。
    case cleared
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
