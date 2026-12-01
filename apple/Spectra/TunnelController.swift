import NetworkExtension
import SwiftUI
import os

/// App 一侧的 IPC 诊断日志（docs/design/app-ipc.md 5.7）：真机上在"控制台"里按 subsystem 过滤。
private let ipcLog = Logger(subsystem: "com.zayrick.spectra", category: "ipc")

/// 策略页显示的一份分组和出站模式（docs/design/app-ipc.md 1）：在线时是扩展的快照，离线时是预览。随时可以丢掉重新拉。
struct PolicySnapshot {
    /// 这份分组从哪来，也是界面上一行的身份：点击带着渲染时的 origin，和现在的对不上就不执行。
    enum Origin: Equatable {
        /// 扩展里的一次运行。
        case live(UUID)
        /// 离线预览，带着所用配置内容的摘要（没有配置时是 nil）。
        case preview(Data?)

        var isLive: Bool {
            if case .live = self { return true }
            return false
        }
    }

    let groups: [GroupState]
    /// 离线时没有配置文件是 nil。
    let mode: ModeState?
    let origin: Origin
    /// 在线时扩展给的快照（排序、运行配置的摘要）。
    let live: GroupsSnapshot?
    /// 预览时选择文件读不出来或坏了（预览当作没有选择）。
    let problem: String?
}

/// 显示的分组和"现在应该显示的"同步上了没有（docs/design/app-ipc.md 5.4）。
enum PolicySync: Equatable {
    /// 过渡状态（连接中、断开中……）：不读，保留旧的、只读，等状态变化。
    case idle
    case syncing
    case synced
    /// 重试用尽还是失败：保留旧的快照，只读。
    case failed(String)
}

/// 手动测速时一个分组怎么显示。
enum ProbePhase: Equatable {
    /// 正在测（编号是哪一次）：成员都转圈，不显示旧结果。
    case loading(Int)
    /// 测速中断或者出错：成员和分组都不显示结果。
    case cleared
}

/// 策略页最上面的提示。
struct PolicyNotice: Identifiable {
    enum Tone { case error, warning }
    let id: String
    let text: String
    let tone: Tone
}

/// 离线预选保存失败的一项。启动时还算数的先报错、不启动（docs/design/groups.md 第 7 节）。
private struct FailedCommit {
    let key: PolicyChoice.Key
    /// 点击时预览所用配置的摘要。
    let digest: Data
    /// 点击时的离线"一段"（`offlineEpoch`）：在线保存成功只清在它之前点的。
    let epoch: Int

    /// 对这份配置还算不算数：分组的选择只对同一份配置，出站模式不分配置（`mode.json` 只有一份）。
    func applies(to digest: Data?) -> Bool {
        !key.perConfig || self.digest == digest
    }
}

/// 在线切换生效了、但没写进文件的一项（分组或者出站模式）：下次启动不会用这个选择。
private struct UnsavedSelection {
    let key: PolicyChoice.Key
    let message: String
}

/// App 里唯一的隧道控制器（docs/design/app-ipc.md 第 5 节）：常驻的 VPN manager、生命周期、
/// 和扩展之间的请求，以及策略页的同步和命令。所有窗口、页面共用一个。
@MainActor
final class TunnelController: ObservableObject {
    // MARK: 隧道

    @Published private(set) var status = NEVPNStatus.invalid
    /// 读到过 VPN 配置（或者确认没有）。之前状态未知：显示预览，但不能预选。
    @Published private(set) var loaded = false
    @Published private(set) var busy = false
    @Published private(set) var actionError: String?
    @Published private(set) var disconnectError: String?
    /// 导入的配置文件（所有窗口共用一份）。
    @Published private(set) var config: ConfigurationFile?
    @Published private(set) var configError: String?

    // MARK: 策略

    @Published private(set) var policy: PolicySnapshot?
    @Published private(set) var sync = PolicySync.idle {
        didSet { if sync != oldValue { wake() } }
    }
    /// 最近一次用户操作（切换、预选）的错误。下一次操作、或者在线 / 离线换了时清掉。
    @Published private(set) var policyError: String?
    @Published private var unsaved: [UnsavedSelection] = []
    /// 手动测速的分组（tag 的 UTF-8 字节，见 PolicyGroup）的显示状态，没有的正常显示（docs/design/policy-ui.md 2.4）。
    @Published private(set) var probes: [Data: ProbePhase] = [:]

    // MARK: 内部状态

    private var manager: NETunnelProviderManager?
    private var observers: [NSObjectProtocol] = []
    private var errorLookup: Task<Void, Never>?
    /// 正在读 VPN 配置；读的时候又要求读，读完再读一次。
    private var reloading: Task<Void, Never>?
    private var reloadAgain = false

    /// 刷新"最新的赢"：每次开始刷新（以及进入后台）加一，旧的刷新的结果不再算数。
    private var refreshID = 0
    private var refreshTask: Task<Void, Never>?
    /// 在线切换之后再读一次：外层自动分组由内核异步重新算（见 TunnelResult.selected）。
    private var followUpTask: Task<Void, Never>?
    /// App 在前台。只由 App 级的 scenePhase 回调同步地改（`enterForeground` / `enterBackground`），
    /// 别的地方只读：后台不发起刷新、补读、重试（docs/design/app-ipc.md 5.3）。
    private var active = false {
        didSet { if active != oldValue { wake() } }
    }
    /// 因为 `configurationStale` 重读过 VPN 配置的次数，校准成功后清零：重读后还是过时就不再重读，免得循环。
    private var staleReloads = 0
    /// 等同步状态、前后台变化的在线命令（见 `ready(for:)`）。
    private var waiters: [CheckedContinuation<Void, Never>] = []
    /// 请求编号，只用于日志关联。
    private var requestID: UInt64 = 0
    /// 发给扩展的命令按点击顺序一个接一个地发（docs/design/app-ipc.md 5.5）。
    private var commands: Task<Void, Never>?
    /// 每次测速的编号：迟到的回复只认自己那一次。
    private var probeToken = 0

    /// 导入配置按顺序一个接一个地做，启动等它们完成（否则扩展可能先读到旧的配置）。结果是最后一次导入成不成功。
    private var imports: Task<Bool, Never>?
    /// 离线预选按点击的顺序一个接一个地写（连点 B、C，最后是 C）。不随状态变化丢掉：
    /// 启动要等已经受理的都写完，否则扩展可能先读到旧的选择（docs/design/groups.md 第 7 节）。
    private var commits: Task<Void, Never>?
    /// 离线的"一段"：每离开一次离线状态（开始连接）就加一。离线预选带着点击时的这一段，
    /// 轮到它时已经离开过就放弃：否则一次完整的连接、在线切换、断开之后，排着的旧点击会盖掉在线的新选择。
    private var offlineEpoch = 0
    /// 离线预选保存失败的。同一项之后保存成功了才去掉（见 `clearFailedCommits`）。
    private var failedCommits: [FailedCommit] = []

    deinit {
        for observer in observers { NotificationCenter.default.removeObserver(observer) }
        errorLookup?.cancel()
    }

    // MARK: 派生状态

    /// App 在前台。后台不拉数据（docs/design/app-ipc.md 5.3）。
    var isForeground: Bool { active }

    /// 第几次连接：每离开一次离线状态（开始连接）加一。按连接记的状态（比如扩展版本不兼容）带着它，换了就不算了。
    var connectionEpoch: Int { offlineEpoch }

    /// 隧道没在运行（也没在连接、断开），显示预览。
    var offline: Bool { status == .invalid || status == .disconnected }

    private enum Target { case live, preview }

    /// 现在应该显示的数据来源：过渡状态（连接中、断开中、重新连接中）是 nil，不读。
    private var target: Target? {
        if offline { return .preview }
        return status == .connected ? .live : nil
    }

    /// 隧道运行中，用的配置和磁盘上现在的不一样：新配置下次启动使用。由运行身份里的摘要判断，App 重开后也对。
    var importedWhileRunning: Bool {
        guard !offline, let running = policy?.live?.run.configDigest, let config else { return false }
        return running != config.digest
    }

    /// 现在能不能切换 selector 和出站模式。在线：和扩展同步上了才能（显示的可能已经过时）；离线：预选在锁里按摘要核对配置，
    /// 预览刷新的间隙也可以点，但预览算失败时不能。
    var canSelect: Bool {
        guard !busy, let policy else { return false }
        switch policy.origin {
        case .live: return status == .connected && sync == .synced
        case .preview(let digest):
            // 预览算失败（比如配置写错了）时显示的是旧的：不让在上面预选
            if case .failed = sync { return false }
            return loaded && offline && digest != nil
        }
    }

    /// 现在能不能测速：只在运行时有，App 自己不拨号（docs/design/groups.md 7.1）。
    var canProbe: Bool {
        policy?.origin.isLive == true && status == .connected && sync == .synced
    }

    /// 策略页最上面的提示（docs/design/app-ipc.md 5.6）。
    var policyNotices: [PolicyNotice] {
        var notices: [PolicyNotice] = []
        if let policyError { notices.append(PolicyNotice(id: "action", text: policyError, tone: .error)) }
        for (index, item) in unsaved.enumerated() {
            notices.append(PolicyNotice(id: "unsaved-\(index)", text: "\(item.key.title)：\(item.message)", tone: .warning))
        }
        if case .failed(let message) = sync, policy != nil {
            notices.append(PolicyNotice(id: "sync", text: "没能同步，显示的是之前的状态（下拉重试）：\(message)", tone: .warning))
        }
        if let problem = policy?.problem { notices.append(PolicyNotice(id: "problem", text: problem, tone: .warning)) }
        return notices
    }

    /// 同步中，而且显示的不是现在该显示的来源（比如连上了、还显示着预览）：页面上标出来。
    var syncingOtherSource: Bool {
        guard sync == .syncing, let policy, let target else { return false }
        return policy.origin.isLive != (target == .live)
    }

    // MARK: 生命周期（docs/design/app-ipc.md 5.2、5.3）

    /// 打开、回到前台：校准连接状态，刷新显示的数据。不重读 VPN 配置（除非还没有）。
    func resume() async {
        installObservers()
        readConfig()
        if manager == nil {
            await reloadManager()
        } else {
            updateStatus()
        }
        scheduleRefresh("resume")
    }

    /// App 回到前台（scenePhase 变成 active 时同步调，之后再调 `resume`）。
    /// 先把显示的标成待校准、再标成前台：后台积压的在线命令不会凭进后台前的"同步上了"抢在校准前发出。
    func enterForeground() {
        if sync == .synced { sync = .syncing }
        active = true
    }

    /// 进入后台：不再自动重试。在途的请求不管，回来时迟到的结果按 run、revision 取舍。
    func enterBackground() {
        active = false
        cancelRefresh()
        followUpTask?.cancel()
    }

    private func installObservers() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] note in
            let changed = note.object as? NEVPNConnection
            Task { @MainActor in
                guard let self, let changed, self.manager?.connection === changed else { return }
                self.updateStatus()
            }
        })
        // 系统里的 VPN 配置变了（包括自己保存引起的、在系统设置里删掉的）：重读
        observers.append(center.addObserver(forName: .NEVPNConfigurationChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in await self?.reloadManager() }
        })
    }

    private func savedManager() async throws -> NETunnelProviderManager? {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        return managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AppGroup.providerID
        }
    }

    /// 重读系统里的 VPN 配置。同时只读一次，读的时候又要求读，读完再读一次。
    private func reloadManager() async {
        reloadAgain = true
        if let reloading {
            await reloading.value
            return
        }
        // 任务在主线程上跑：最后一次检查 reloadAgain 和清掉 reloading 之间没有 await，不会漏掉期间来的要求
        let task = Task { [weak self] in
            guard let self else { return }
            while self.reloadAgain {
                self.reloadAgain = false
                do {
                    self.bind(try await self.savedManager())
                    self.loaded = true
                } catch {
                    self.actionError = error.localizedDescription
                }
            }
            self.reloading = nil
        }
        reloading = task
        await task.value
    }

    /// 换成这个 manager。连接对象换了：旧对象的断开原因不再适用；刷新一次，旧连接上的刷新失去提交资格
    /// （同一个连接对象只看状态有没有变）。
    private func bind(_ profile: NETunnelProviderManager?) {
        let changed = profile?.connection !== manager?.connection
        manager = profile
        updateStatus()
        guard changed else { return }
        if offline, let connection = profile?.connection {
            fetchDisconnectError(connection)
        } else {
            errorLookup?.cancel()
            disconnectError = nil
        }
        scheduleRefresh("manager")
    }

    private func updateStatus() {
        let connection = manager?.connection
        let new = connection?.status ?? .invalid
        guard new != status else { return }
        let wasOffline = offline
        status = new
        ipcLog.info("VPN 状态 \(new.rawValue, privacy: .public)")
        if wasOffline && !offline { offlineEpoch += 1 }
        // 不再是连上的：正在测的不再转圈，显示为空，直到下次测完或者换了数据
        if new != .connected {
            probes = probes.mapValues { _ in .cleared }
        }
        if offline, let connection {
            fetchDisconnectError(connection)
        } else {
            errorLookup?.cancel()
            disconnectError = nil
        }
        scheduleRefresh("status")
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

    // MARK: 启动、停止、配置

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
            failed = failedCommits.filter { $0.applies(to: digest) }.map(\.key.title)
            failedCommits.removeAll { $0.applies(to: digest) }
        }
        if !failed.isEmpty {
            actionError = "\(failed.joined(separator: "、")) 的选择没能保存，这次没有启动；再按一次照原来的选择启动"
            return
        }
        errorLookup?.cancel()
        do {
            let profile = try await savedManager() ?? NETunnelProviderManager()
            switch profile.connection.status {
            case .invalid, .disconnected:
                break
            default:
                bind(profile)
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
            bind(profile)
            loaded = true
            try profile.connection.startVPNTunnel()
            updateStatus()
        } catch {
            actionError = error.localizedDescription
            if let connection = manager?.connection { fetchDisconnectError(connection) }
        }
    }

    func stop() {
        guard let connection = manager?.connection else { return }
        actionError = nil
        connection.stopVPNTunnel()
        updateStatus()
    }

    /// 重读配置文件（手动、导入后）：没运行时也重新预览；运行中仍显示扩展正在用的分组。
    func reloadConfig() {
        readConfig()
        if target == .preview { scheduleRefresh("config") }
    }

    private func readConfig() {
        do {
            config = try ConfigurationFile.current()
            configError = nil
        } catch {
            config = nil
            configError = error.localizedDescription
        }
    }

    /// 导入配置，排在之前的导入后面。
    func importConfig(_ url: URL) async {
        let previous = imports
        let task = Task { [weak self] () -> Bool in
            _ = await previous?.value
            do {
                try await ConfigurationFile.importFile(url)
                self?.reloadConfig()
                return true
            } catch {
                self?.configError = error.localizedDescription
                return false
            }
        }
        imports = task
        _ = await task.value
    }

    // MARK: 刷新（docs/design/app-ipc.md 5.4）

    /// 下拉刷新、"重试"：等这一次刷新做完。
    func refresh() async {
        // 用户手动重试：重新给一次因为 configurationStale 重读 VPN 配置的机会（上一次重读可能失败了）
        staleReloads = 0
        scheduleRefresh("manual")
        await refreshTask?.value
    }

    private func cancelRefresh() {
        refreshID += 1
        refreshTask?.cancel()
        refreshTask = nil
    }

    /// 按现在的数据来源刷新，新的取消旧的。
    private func scheduleRefresh(_ reason: String) {
        cancelRefresh()
        // 后台不刷新，回到前台时 resume 会刷新。在那之前显示的不算同步上（在线命令等着，见 ready(for:)）
        guard active else {
            if sync == .synced { sync = .syncing }
            return
        }
        guard let target else {
            sync = .idle
            return
        }
        let id = refreshID
        sync = .syncing
        refreshTask = Task { [weak self] in
            switch target {
            case .preview: await self?.refreshPreview(id: id)
            case .live: await self?.refreshLive(id: id, reason: reason)
            }
        }
    }

    private func refreshPreview(id: Int) async {
        // 取消不会阻止任务开始，自己先看一眼还算不算数
        guard id == refreshID, active else { return }
        let result = await withBackgroundTime { gate in try GroupPreview.compute(gate: gate) }
        // 期间又有新的刷新、或者不再是离线了，这份就过时了
        guard id == refreshID, offline else { return }
        switch result {
        case .success(let snapshot):
            let origin = PolicySnapshot.Origin.preview(snapshot.digest)
            if policy?.origin.isLive != false {
                // 从在线（或者什么都没有）换到预览：在线的提示不再适用
                policyError = nil
            }
            if policy?.origin != origin { probes = [:] }
            unsaved = []
            policy = PolicySnapshot(
                groups: snapshot.groups, mode: snapshot.mode, origin: origin, live: nil, problem: snapshot.problem
            )
            sync = .synced
        case .failure(let error):
            // 保留现在显示的（只读），标成没同步上
            sync = .failed(error.localizedDescription)
        }
    }

    /// 读扩展的分组。暂时性的失败间隔 0.5、2 秒再试，三次都失败才算失败。
    private func refreshLive(id: Int, reason: String) async {
        let delays: [Duration] = [.milliseconds(500), .seconds(2)]
        var attempt = 0
        while true {
            guard id == refreshID, active else { return }
            do {
                let result = try await request(.groups, run: nil, timeout: 8)
                guard case .groups(let snapshot) = result else {
                    throw TunnelFailure(.unsupported, "扩展的回复不对，重新连接一次 VPN")
                }
                // 只有当前的校准刷新、连着的时候能确认或者换成另一次运行（docs/design/app-ipc.md 3.2）；
                // 被取代了的只能更新同一次运行
                guard id == refreshID, status == .connected else { return apply(snapshot, establishing: false) }
                apply(snapshot, establishing: true)
                staleReloads = 0
                sync = .synced
                return
            } catch {
                guard id == refreshID else { return }
                let failure = error as? TunnelFailure ?? TunnelFailure(.transport, error.localizedDescription)
                // VPN 配置过时了：重读一次。连接对象换了会另起一轮刷新（这一轮就此作废）；
                // 重读后还是过时就按普通的暂时性失败计次数，不再重读
                if failure.kind == .staleConfiguration, staleReloads == 0 {
                    staleReloads += 1
                    await reloadManager()
                    guard id == refreshID else { return }
                }
                if failure.isTransient, attempt < delays.count, status == .connected {
                    ipcLog.notice("读分组失败（\(reason, privacy: .public)，第 \(attempt + 1) 次）：\(failure.message, privacy: .public)")
                    do { try await Task.sleep(for: delays[attempt]) } catch { return }
                    attempt += 1
                    guard status == .connected else { return }
                    continue
                }
                ipcLog.error("读分组失败（\(reason, privacy: .public)）：\(failure.message, privacy: .public)")
                sync = .failed(failure.message)
                return
            }
        }
    }

    /// 采用一份在线快照（docs/design/app-ipc.md 3.2）。同一次运行只采用 revision 更大的；
    /// 换成另一次运行只能由当前的校准刷新（`establishing`）做，命令、测速的回复只能更新现在显示的这一次运行。
    /// 不比较不同运行的启动时间：那是墙钟，可能被调。
    private func apply(_ snapshot: GroupsSnapshot, establishing: Bool) {
        guard !offline else { return }
        let origin = PolicySnapshot.Origin.live(snapshot.run.id)
        if policy?.origin == origin {
            if let current = policy?.live, snapshot.revision <= current.revision { return }
        } else {
            guard establishing else { return }
            // 新的一次运行：上一次的测速遮罩、没保存的提示、操作错误都不适用了；
            // 新的点击不排在上一次运行没发完的命令后面（它们轮到时会因为运行不对而放弃）
            commands = nil
            probes = [:]
            unsaved = []
            policyError = nil
        }
        policy = PolicySnapshot(groups: snapshot.groups, mode: snapshot.mode, origin: origin, live: snapshot, problem: nil)
    }

    // MARK: 命令（docs/design/app-ipc.md 5.5）

    /// 切换 selector。点击时（同步）取定分组和这一行的 origin：分组按 tag（字节相同）从现在显示的列表里找。
    func select(group tag: String, member: String, origin: PolicySnapshot.Origin) {
        guard let group = policy?.groups.first(where: { sameTag($0.tag, tag) }),
              group.members.contains(where: { sameTag($0.tag, member) }) else { return }
        choose(.member(group, member), origin: origin)
    }

    /// 切换出站模式（docs/design/mode.md）。`origin` 是渲染这个控件时的。
    func setMode(_ mode: OutboundMode, origin: PolicySnapshot.Origin) {
        guard policy?.mode != nil else { return }
        choose(.mode(mode), origin: origin)
    }

    /// 在线排进命令队列发给扩展，离线排进预选队列写文件。
    private func choose(_ choice: PolicyChoice, origin: PolicySnapshot.Origin) {
        guard canSelect, policy?.origin == origin else { return }
        switch origin {
        case .live(let run):
            // 点击之前受理的离线预选先写完：否则它迟到的写入会盖掉这次在线切换保存的
            let pending = commits
            let epoch = offlineEpoch
            enqueue { [weak self] in
                await pending?.value
                await self?.send(choice, run: run, epoch: epoch)
            }
        case .preview(let digest):
            guard let digest else { return }
            let epoch = offlineEpoch
            let previous = commits
            commits = Task { [weak self] in
                await previous?.value
                await self?.commit(choice, digest: digest, epoch: epoch)
            }
        }
    }

    private func enqueue(_ work: @escaping @MainActor () async -> Void) {
        let previous = commands
        commands = Task {
            await previous?.value
            await work()
        }
    }

    /// 轮到一个在线命令时还能不能发：还是这次运行、连着、和扩展同步上了。正在校准就等它做完再看
    /// （同一次运行里已经受理的点击按顺序等，不在可能过时的快照上发）。
    /// 等的是状态，不是某一个刷新任务：刷新被新的取代就跟着新的，在后台就等回到前台。
    private func ready(for run: UUID) async -> Bool {
        while policy?.origin == .live(run), status == .connected, !active || sync == .syncing {
            await withCheckedContinuation { waiters.append($0) }
        }
        return active && policy?.origin == .live(run) && status == .connected && sync == .synced
    }

    /// 同步状态、前后台变了：叫醒等着的命令，它们自己再看一遍。
    private func wake() {
        let waiting = waiters
        waiters = []
        for waiter in waiting { waiter.resume() }
    }

    /// 系统说 VPN 配置过时了：重读一次（校准成功之前只重读一次）。重读了返回 true。
    @discardableResult
    private func recoverStale() -> Bool {
        guard staleReloads == 0 else { return false }
        staleReloads += 1
        Task { await reloadManager() }
        return true
    }

    /// `epoch`：点击时的离线"一段"，保存成功时清掉在它之前点的离线预选的失败记录。
    private func send(_ choice: PolicyChoice, run: UUID, epoch: Int) async {
        // 轮到它时显示的已经不是这次运行：丢掉；同一次运行但没同步上：不发，告诉用户
        guard await ready(for: run) else {
            if policy?.origin == .live(run) { policyError = "没有切换到 \(choice.target)：还没和扩展同步上，稍后再试" }
            return
        }
        do {
            let result = try await request(choice.command, run: run, timeout: 10)
            guard case .selected(let snapshot, let saveError) = result else {
                throw TunnelFailure(.unsupported, "扩展的回复不对，重新连接一次 VPN")
            }
            // 快照可能已经被更新的盖过（丢掉），但切换、保存的结果属于这次操作，照样处理
            if let snapshot { apply(snapshot, establishing: false) }
            // 已经写进文件：界面换了也要清（回复晚到时可能已经是离线预览了）
            if saveError == nil {
                clearFailedCommits(choice.key, digest: snapshot?.run.configDigest, before: epoch)
            }
            guard policy?.origin == .live(run) else { return }
            policyError = nil
            unsaved.removeAll { $0.key.same(choice.key) }
            if let saveError { unsaved.append(UnsavedSelection(key: choice.key, message: saveError)) }
            if snapshot == nil {
                // 切换生效了但没拿到快照：界面上还是旧的选择，正式校准一次（期间只读）
                scheduleRefresh("select")
            } else if case .member = choice {
                // 外层自动分组由内核异步重新算；换模式的回复已经是确定的
                followUp(run: run)
            }
        } catch {
            guard policy?.origin == .live(run) else { return }
            let failure = error as? TunnelFailure ?? TunnelFailure(.transport, error.localizedDescription)
            switch failure.kind {
            case .unsent, .staleConfiguration:
                // 没发出去：肯定没执行
                policyError = "切换没有发出去：\(failure.message)"
                if failure.kind == .staleConfiguration { recoverStale() }
            case .transport:
                // 结果未知：不重发（可能盖掉之后的操作），重新读一次让界面是真实状态。读到的只能说明现在选中了谁，
                // 不能说明保存了没有
                policyError = "不确定切换有没有生效：\(failure.message)"
                scheduleRefresh("select")
            default:
                policyError = failure.message
                scheduleRefresh("select")
            }
        }
    }

    /// 在线切换之后过一会儿再读一次，外层自动分组跟上。不改同步状态（不挡住点击），只更新同一次运行。
    private func followUp(run: UUID) {
        followUpTask?.cancel()
        followUpTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            guard let self, self.active, self.policy?.origin == .live(run), self.status == .connected else { return }
            do {
                guard case .groups(let snapshot) = try await self.request(.groups, run: nil, timeout: 8) else { return }
                self.apply(snapshot, establishing: false)
            } catch let failure as TunnelFailure where failure.kind == .staleConfiguration {
                // 补读是尽力而为的；配置过时了转成有次数限制的校准
                self.scheduleRefresh("follow-up")
            } catch {}
        }
    }

    /// 写一个离线预选。点击之后离开过离线状态（比如从系统设置启动了）就放弃：迟到的离线点击不能变成在线的选择，
    /// 也不能盖掉在线时的新选择。
    private func commit(_ choice: PolicyChoice, digest: Data, epoch: Int) async {
        guard offline, epoch == offlineEpoch else { return }
        let result = await withBackgroundTime { gate in
            try GroupPreview.commit(choice, digest: digest, gate: gate)
        }
        let current = offline && epoch == offlineEpoch
        switch result {
        case .success:
            clearFailedCommits(choice.key, digest: digest)
            if current {
                policyError = nil
                scheduleRefresh("commit")
            }
        case .failure(let error as GroupPreview.ConfigChanged):
            // 没写：配置换了，这次点击不算数，也不改之前的失败记录
            if current {
                policyError = error.localizedDescription
                scheduleRefresh("commit")
            }
        case .failure(let error):
            // 读写文件失败：保留现在的预览（重读也可能失败，失败时会显示默认项，看起来像选择丢了）
            // 同一项、同一份配置只记一条（记最新的这次点击）
            failedCommits.removeAll { $0.key.same(choice.key) && $0.digest == digest }
            failedCommits.append(FailedCommit(key: choice.key, digest: digest, epoch: epoch))
            if current { policyError = error.localizedDescription }
        }
    }

    /// 一项保存成功了：之前同一项保存失败的记录不再拦启动（`digest` 是这次保存对应的配置，
    /// 只对按配置记的分组选择有意义）。`before`：只清这一段离线之前点的，之后点的失败照样算数。
    private func clearFailedCommits(_ key: PolicyChoice.Key, digest: Data?, before: Int = .max) {
        failedCommits.removeAll { $0.key.same(key) && $0.applies(to: digest) && $0.epoch < before }
    }

    /// 测一轮分组（docs/design/policy-ui.md 2.4）。`origin` 是渲染这个按钮时的。
    /// 测速请求排在之前点的切换后面发出（否则可能测到切换前的节点），发出去就放行后面的命令：
    /// 扩展等内核测完才回复，一轮要几秒到几十秒，不能挡住切换。
    func probe(group: String, origin: PolicySnapshot.Origin) {
        let id = Data(group.utf8)
        guard canProbe, policy?.origin == origin, case .live(let run) = origin else { return }
        if case .loading = probes[id] { return }
        probeToken += 1
        let token = probeToken
        probes[id] = .loading(token)
        // 已经是别的一次测速、或者换了数据（遮罩被清掉了）：不再动它
        let current = { [weak self] in self?.probes[id] == .loading(token) }
        enqueue { [weak self] in
            guard let self, current() else { return }
            guard await self.ready(for: run), current() else {
                if current() { self.probes[id] = .cleared }
                return
            }
            self.post(.probe(group: group), run: run, timeout: 120) { [weak self] result in
                guard let self else { return }
                switch result {
                case .success(.groups(let snapshot)):
                    // 测完：回复里是测完后取的快照。可能已经被更新的盖过，但这次测速照样结束
                    self.apply(snapshot, establishing: false)
                    if current() { self.probes[id] = nil }
                case .failure(let failure) where failure.kind == .staleRun:
                    // 扩展已经是另一次运行了：安静地撤掉转圈，校准一次（不重发）
                    if current() { self.probes[id] = .cleared }
                    if self.policy?.origin == .live(run) { self.scheduleRefresh("probe") }
                default:
                    // 中断、出错、超时：这个分组显示为空，直到下次测完（不另外报错）
                    if current() { self.probes[id] = .cleared }
                    if case .failure(let failure) = result, failure.kind == .staleConfiguration { self.recoverStale() }
                }
            }
        }
    }

    // MARK: 请求（docs/design/app-ipc.md 第 3 节）

    /// 发一个请求给扩展，等回复。别的页面（连接、日志）也经过它发，不自己发 IPC（docs/design/app-ipc.md 5.1）。
    /// 回复是 `failure` 的抛 `TunnelFailure`。
    func request(_ command: TunnelCommand, run: UUID?, timeout: Double) async throws -> TunnelResult {
        try await withCheckedThrowingContinuation { continuation in
            post(command, run: run, timeout: timeout) { continuation.resume(with: $0) }
        }
    }

    /// 发一个请求给扩展。`completion` 在主线程上正好调一次：回复、发不出去、或者超时。回复是 `failure` 的也走失败。
    /// 谁赢在原始回调的入口、解码之前就定下（线程安全，按截止时间），主线程只负责交付。
    private func post(
        _ command: TunnelCommand, run: UUID?, timeout: Double,
        completion: @escaping @MainActor (Result<TunnelResult, TunnelFailure>) -> Void
    ) {
        requestID += 1
        let id = requestID
        // 截止时间按发出时算，用连续时钟（挂起期间也走）：挂起很久回来时马上就超时，不是再等一整段
        let began = ContinuousClock.now
        let once = Once()
        let deliver: @Sendable (Result<TunnelResult, TunnelFailure>) -> Void = { result in
            Task { @MainActor in
                let elapsed = ContinuousClock.now - began
                switch result {
                case .success:
                    ipcLog.debug("#\(id) \(command.name, privacy: .public) 成功，\(elapsed, privacy: .public)")
                case .failure(let failure):
                    ipcLog.notice("#\(id) \(command.name, privacy: .public) 失败（\(failure.kind.rawValue, privacy: .public)），\(elapsed, privacy: .public)：\(failure.message, privacy: .public)")
                }
                completion(result)
            }
        }
        let fail = { (failure: TunnelFailure) in
            guard once.claim() else { return }
            deliver(.failure(failure))
        }
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else {
            return fail(TunnelFailure(.notRunning, "隧道没有在运行"))
        }
        let deadline: ContinuousClock.Instant
        do {
            let data = try JSONEncoder().encode(TunnelRequest(id: id, run: run, command: command))
            // 截止时间从真正发出时算；超时的定时在发出之后才排上，不会在发出之前就判超时
            deadline = ContinuousClock.now + .seconds(timeout)
            try session.sendProviderMessage(data) { reply in
                // 过了截止时间才到的回复不算（超时那边会赢）
                guard ContinuousClock.now < deadline, once.claim() else { return }
                deliver(Self.decode(reply))
            }
        } catch {
            // 系统里的 VPN 配置过时了：由发起的一方决定怎么重读（docs/design/app-ipc.md 5.2）
            if (error as? NEVPNError)?.code == .configurationStale {
                return fail(TunnelFailure(.staleConfiguration, "VPN 配置过时了：\(error.localizedDescription)"))
            }
            return fail(TunnelFailure(.unsent, error.localizedDescription))
        }
        // 回复已经先到了的话，Once 会马上取消这个定时
        once.timer = Task.detached {
            do { try await Task.sleep(until: deadline, clock: .continuous) } catch { return }
            guard once.claim() else { return }
            deliver(.failure(TunnelFailure(.transport, "扩展 \(Int(timeout)) 秒没有回复")))
        }
    }

    /// 先解最小信封看版本，再解正文（docs/design/app-ipc.md 3.1）。
    private nonisolated static func decode(_ data: Data?) -> Result<TunnelResult, TunnelFailure> {
        guard let data else { return .failure(TunnelFailure(.transport, "扩展没有回复")) }
        let envelope = try? JSONDecoder().decode(TunnelEnvelope.self, from: data)
        // 没有信封（协议版本 1 之前的扩展）、或者版本不同：App 更新后旧的扩展还在跑
        guard envelope?.version == TunnelIPC.version else {
            return .failure(TunnelFailure(.unsupported, "App 和扩展的版本不同，重新连接一次 VPN"))
        }
        guard let reply = try? JSONDecoder().decode(TunnelReply.self, from: data) else {
            return .failure(TunnelFailure(.unsupported, "扩展的回复格式不对"))
        }
        if case .failure(let failure) = reply.result { return .failure(failure) }
        return .success(reply.result)
    }
}

/// 回复、发不出去和超时谁先到算谁。在系统的回调线程、定时任务和主线程上都会用，用锁保护。赢的取消超时的定时任务。
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var used = false
    private var pending: Task<Void, Never>?

    var timer: Task<Void, Never>? {
        get { lock.withLock { pending } }
        set {
            let cancel = lock.withLock { () -> Bool in
                pending = newValue
                return used
            }
            if cancel { newValue?.cancel() }
        }
    }

    func claim() -> Bool {
        let (won, timer) = lock.withLock { () -> (Bool, Task<Void, Never>?) in
            defer { used = true }
            return (!used, pending)
        }
        if won { timer?.cancel() }
        return won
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
