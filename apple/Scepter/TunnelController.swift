import NetworkExtension
import SwiftUI
import os

/// App 一侧的 IPC 诊断日志（docs/design/app-ipc.md 5.7）：真机上在"控制台"里按 subsystem 过滤。
private let ipcLog = Logger(subsystem: "com.zayrick.scepter", category: "ipc")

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
    /// 预览时保存的选择、模式文件读不出来或坏了（预览当作没有）。在线时没有。
    let problems: PolicyProblems
}

/// 一次启动的结果，只交给发起的人（docs/design/app-ipc.md 5.6）。
enum StartOutcome: Equatable {
    case connected
    /// 被停掉了、或者已经在运行（别处启动的）：不是失败，不提示。
    case cancelled
    case failed(String)
}

/// 显示的分组和"现在应该显示的"同步上了没有（docs/design/app-ipc.md 5.4）。
enum PolicySync: Equatable {
    /// 过渡状态（连接中、断开中……）：不读，保留旧的、只读，等状态变化。
    case idle
    case syncing
    case synced
    /// 重试用尽还是失败：保留旧的快照，只读。
    case failed(String)

    var failed: Bool {
        if case .failed = self { return true }
        return false
    }
}

/// 策略的提示（docs/design/app-ipc.md 5.6）。按归属显示：出站模式的在首页，分组的在策略页，两边都相关的两边都显示。
struct PolicyNotice: Identifiable {
    enum Tone { case error, warning }
    enum Scope { case mode, groups }

    enum ID: Hashable {
        case choice(PolicyChoice.Key)
        case unsaved(PolicyChoice.Key)
        case sync
        case modeFile
        case selectionsFile
    }

    /// 按问题定的，同一个问题一直是同一个 ID（列表里不会因为别的提示出现、消失而换行）。
    let id: ID
    let text: String
    let tone: Tone
    /// nil：两边都相关（比如没同步上）。
    let scope: Scope?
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

/// 用户点了、还没确认的选择（docs/design/app-ipc.md 5.5）。界面马上按它显示（`displayedPolicy`），
/// 只有这一次点击自己的结果能撤掉它：连点 B、C 时 B 的回复不会把界面拨回 B。
private struct PendingChoice {
    let choice: PolicyChoice
    /// 第几次点击，同一项新的点击覆盖旧的。
    let token: Int
    /// 点击时显示的分组来源；换了来源（另一次运行、预览和在线互换）就作废。
    let origin: PolicySnapshot.Origin
    /// 已经成功，等这个编号（或者更新的）的刷新读到再撤掉：成功的回复里没有快照时，写入之后才开始的读取才能确认它。
    var confirmedBy: Int?
    /// 同一项较早的一次点击已经写进去了、还在等读：这次失败时回到它，不回到更早的确认状态（磁盘上已经是它了）。
    var fallback: Fallback?

    struct Fallback {
        let choice: PolicyChoice
        let confirmedBy: Int
    }
}

/// 一次点击的结果（见 `TunnelController.settle`）。
private enum Settlement {
    /// 没生效（被拒、没发出去、配置换了、写文件失败）：马上回到确认的状态。
    case failed
    /// 生效了，回复里的快照已经采用：确认的状态就是它。
    case applied
    /// 生效了（或者结果未知），等这个编号的刷新读到。
    case confirmedBy(Int)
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
    /// 连接中，启动要等的规则集还差几份没下载（见 `watchRuleSets`）。不缺、还不知道都是 0。
    @Published private(set) var missingRuleSets = 0
    private var ruleSetWatch: Task<Void, Never>?
    /// 读系统里的 VPN 配置失败（读成功、或者启动时重新保存后清掉）。启动本身的失败由 `start()` 交给发起的人。
    @Published private(set) var profileError: String?
    @Published private(set) var disconnectError: String?
    /// 所有配置，按名字排。
    @Published private(set) var configs: [Configuration] = []
    /// 选中的那份：下次启动、重载用它。
    @Published private(set) var config: Configuration?
    /// 规则集页的状态。
    private(set) lazy var ruleSets = RuleSetStore(vpn: self)
    /// 正在让运行中的隧道换上新配置。
    @Published private(set) var applying = false
    /// 上一次没换成的原因，到下一次换、换选中的配置、重新连接为止。
    @Published private(set) var applyError: String?
    @Published private(set) var configError: String?

    // MARK: 策略

    @Published private(set) var policy: PolicySnapshot?
    @Published private(set) var sync = PolicySync.idle {
        didSet {
            guard sync != oldValue else { return }
            switch sync {
            case .failed(let message): syncFailure = message
            case .synced: syncFailure = nil
            case .idle, .syncing: break
            }
            wake()
        }
    }
    /// 最近一次没同步上的原因，直到下一次读成功才清掉：重试期间提示留在原处，不先消失再出现。
    @Published private(set) var syncFailure: String?
    /// 切换的错误，按选择项各记各的（出站模式的显示在首页，分组的在策略页）。同一项之后成功了、或者换了来源时清掉。
    @Published private var choiceErrors: [PolicyChoice.Key: String] = [:]
    @Published private var pendingChoices: [PolicyChoice.Key: PendingChoice] = [:]
    @Published private var unsaved: [UnsavedSelection] = []
    /// 算出现在这份预览的输入（`policy` 是预览时），预选时用。
    private var previewInputs: KernelInputs?
    /// 正在手动测速的分组、成员 → 这一次的编号（docs/design/policy-ui.md 2.4）。
    /// 只管转不转圈；成员显示的一直是内核发布的结果，整组的测完整轮一起换。
    @Published private(set) var probing: [ProbeTarget: Int] = [:]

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
    /// 回到前台的次数。在途的只读请求发出前记下，回复时对不上就作废：进后台前发出、回前台后才到的回复
    /// 不能凭"现在又在前台了"被当成现在的。
    private(set) var foregrounds = 0
    /// 因为 `configurationStale` 重读过 VPN 配置的次数，校准成功后清零：重读后还是过时就不再重读，免得循环。
    private var staleReloads = 0
    /// 等同步状态、前后台变化的在线命令（见 `ready(for:)`）。
    private var waiters: [CheckedContinuation<Void, Never>] = []
    /// 请求编号，只用于日志关联。
    private var requestID: UInt64 = 0
    /// 发给扩展的命令按点击顺序一个接一个地发（docs/design/app-ipc.md 5.5）。
    private var commands: Task<Void, Never>?
    /// 每次测速的编号：迟到的回复只认自己那一次。
    /// 有一次启动从受理到有结果之间（比 `busy` 长：等结果期间不算忙，照样可以取消）。
    @Published private(set) var starting = false
    /// 最近一次连上的是哪一段在线期间（`offlineEpoch`）。在状态变化时就记下：连上后马上又断开，
    /// 等结果的一方被叫醒时只看得到断开，靠它知道这次其实连上过。
    private var connectedEpoch: Int?
    /// 用户在哪一段在线期间（`offlineEpoch`）按了停止：那一段回到离线是自己停的，不算启动失败。
    private var stoppedEpoch: Int?
    private var probeToken = 0
    private var choiceToken = 0

    /// 对配置的改动（导入、选中、删除……）按顺序一个接一个地做，启动等它们完成（否则扩展可能先读到旧的配置）。
    /// 结果是最后一次成不成功。
    private var configChanges: Task<Bool, Never>?
    /// 离线预选按点击的顺序一个接一个地写（连点 B、C，最后是 C）。不随状态变化丢掉：
    /// 启动要等已经受理的都写完，否则扩展可能先读到旧的选择（docs/design/groups.md 第 7 节）。
    private var commits: Task<Void, Never>?
    /// 离线的"一段"：每离开一次离线状态（开始连接）就加一。离线预选带着点击时的这一段，
    /// 轮到它时已经离开过就放弃：否则一次完整的连接、在线切换、断开之后，排着的旧点击会盖掉在线的新选择。
    private var offlineEpoch = 0
    /// 离线预选保存失败的。同一项之后保存成功了才去掉（见 `clearFailedCommits`）。
    private var failedCommits: [FailedCommit] = []

    /// 先同步读一次配置文件（很小）：第一帧就知道有没有配置，不会先显示「导入配置」再消失。
    init() {
        readConfig()
    }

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

    /// 这次连上的时间，系统记的。
    var connectedSince: Date? { manager?.connection.connectedDate }

    /// 读到过 VPN 配置，而且确实没在运行。界面上「未连接」「隧道没有运行」只看它：
    /// 读到之前状态是 `.invalid`，VPN 其实可能开着（App 重开时），不能先说没连再改口。
    var confirmedOffline: Bool { loaded && offline }

    private enum Target { case live, preview }

    /// 现在应该显示的数据来源：过渡状态（连接中、断开中、重新连接中）是 nil，不读。
    private var target: Target? {
        if offline { return .preview }
        return status == .connected ? .live : nil
    }

    /// 隧道运行中，用的配置和磁盘上现在的不一样：新配置还没用上（`applyConfig`，或者下次启动）。由运行身份里的摘要判断，App 重开后也对。
    var importedWhileRunning: Bool {
        guard let runningDigest, let config else { return false }
        return runningDigest != config.digest
    }

    /// 隧道正在用的配置的摘要。没在运行、还没问到是 nil。
    var runningDigest: Data? { offline ? nil : policy?.live?.run.configDigest }

    /// 隧道开着时，选中的和正在用的不能删；还不知道正在用哪一份时都不能删。
    func canDelete(_ item: Configuration) -> Bool {
        if offline { return true }
        guard let runningDigest else { return false }
        return item.id != config?.id && item.digest != runningDigest
    }

    /// 现在受不受理切换 selector 和出站模式。只决定点击算不算数，界面不随它变（docs/design/app-ipc.md 5.6）。
    /// 在线：同一次运行在校准中也受理，命令排队等校准完再发（`ready(for:)`），校准失败时不受理；
    /// 离线：预选在锁里按摘要核对配置，预览刷新的间隙也可以点，但预览算失败时不能。
    private var canSelect: Bool {
        guard !busy, let policy else { return false }
        switch policy.origin {
        case .live: return status == .connected && (sync == .synced || sync == .syncing)
        case .preview(let digest):
            // 预览算失败（比如配置写错了）时显示的是旧的：不让在上面预选
            return !sync.failed && loaded && offline && digest != nil
        }
    }

    /// 现在受不受理测速：只在运行时有，App 自己不拨号（docs/design/groups.md 7.1）。和切换一样，校准中排队。
    private var canProbe: Bool {
        policy?.origin.isLive == true && status == .connected && (sync == .synced || sync == .syncing)
    }

    /// 界面显示的分组和出站模式：确认的状态（`policy`）叠上还没确认的选择。界面只读它，内部的核对只看 `policy`。
    var displayedPolicy: PolicySnapshot? {
        guard let policy else { return nil }
        let pending = pendingChoices.values.filter { $0.origin == policy.origin }
        guard !pending.isEmpty else { return policy }
        var groups = policy.groups
        var mode = policy.mode
        for item in pending {
            switch item.choice {
            case .member(let group, let member):
                if let index = groups.firstIndex(where: { sameTag($0.tag, group.tag) }) { groups[index].selected = member }
            case .mode(let selected):
                mode = mode.map { ModeState(mode: selected, global: $0.global, direct: $0.direct) }
            }
        }
        return PolicySnapshot(groups: groups, mode: mode, origin: policy.origin, live: policy.live, problems: policy.problems)
    }

    /// `scope` 这一边要显示的提示（docs/design/app-ipc.md 5.6）：归它的，加上两边都相关的。
    func policyNotices(_ scope: PolicyNotice.Scope) -> [PolicyNotice] {
        let scopeOf = { (key: PolicyChoice.Key) -> PolicyNotice.Scope in key == .mode ? .mode : .groups }
        var notices: [PolicyNotice] = []
        // 按选择项排好，免得字典的顺序让提示换位置
        for (key, message) in choiceErrors.sorted(by: { $0.key.title < $1.key.title }) {
            notices.append(PolicyNotice(id: .choice(key), text: message, tone: .error, scope: scopeOf(key)))
        }
        for item in unsaved {
            notices.append(PolicyNotice(
                id: .unsaved(item.key), text: "\(item.key.title)：\(item.message)", tone: .warning, scope: scopeOf(item.key)
            ))
        }
        if let syncFailure {
            notices.append(PolicyNotice(
                id: .sync, text: "没能同步，显示的是之前的状态（下拉重试）：\(syncFailure)", tone: .warning, scope: nil
            ))
        }
        if let problem = policy?.problems.mode {
            notices.append(PolicyNotice(id: .modeFile, text: problem, tone: .warning, scope: .mode))
        }
        if let problem = policy?.problems.selections {
            notices.append(PolicyNotice(id: .selectionsFile, text: problem, tone: .warning, scope: .groups))
        }
        return notices.filter { $0.scope == nil || $0.scope == scope }
    }

    // MARK: 生命周期（docs/design/app-ipc.md 5.2、5.3）

    /// 打开、回到前台：校准连接状态，刷新显示的数据。不重读 VPN 配置（除非还没有）。
    func resume() async {
        installObservers()
        readConfig()
        if ConfigurationLibrary.needsMigration() {
            await changeConfigs { gate in try ConfigurationLibrary.migrate(gate: gate) }
        }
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
        foregrounds += 1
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
                    self.profileError = nil
                } catch {
                    self.profileError = error.localizedDescription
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
        wake()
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
        // 等状态的（启动的结果、排队的命令）自己再看一遍
        defer { wake() }
        ipcLog.info("VPN 状态 \(new.rawValue, privacy: .public)")
        if wasOffline && !offline {
            offlineEpoch += 1
            applyError = nil
        }
        if new == .connected { connectedEpoch = offlineEpoch }
        // 不再是连上的：测速按钮不再转圈（结果照旧显示上一轮的）
        if new != .connected { probing = [:] }
        watchRuleSets()
        if offline, let connection {
            fetchDisconnectError(connection)
        } else {
            errorLookup?.cancel()
            disconnectError = nil
        }
        scheduleRefresh("status")
    }

    /// 扩展启动时先下载缺的规则集（docs/design/rule-set.md 7.4），系统只报「连接中」。下载好一份就存一份，
    /// 所以连接中看磁盘上还缺几份就知道进度。只读，不联网。读一次要解析所有名单：正常的启动不到一秒，
    /// 等一秒还没连上才看；不缺了就不再看。
    private func watchRuleSets() {
        ruleSetWatch?.cancel()
        ruleSetWatch = nil
        missingRuleSets = 0
        guard status == .connecting else { return }
        ruleSetWatch = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1))
            while !Task.isCancelled {
                if self?.active == true {
                    let missing = await RuleSetStore.missingOnDisk()
                    guard !Task.isCancelled else { return }
                    self?.missingRuleSets = missing
                    if missing == 0 { return }
                }
                try? await Task.sleep(for: .seconds(1))
            }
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

    // MARK: 启动、停止、配置

    /// 启动，等到这一次启动有结果：连上了、被停掉了，或者失败（包括扩展在连上之前就失败、原因稍后才从系统读到的）。
    /// 结果只交给调用的人（发起启动的那个窗口），别的窗口不弹（docs/design/app-ipc.md 5.6）。
    @discardableResult
    func start() async -> StartOutcome {
        // 同时只有一次启动在等结果：别的窗口这时再按不会冒领它的结果
        guard !starting else { return .cancelled }
        starting = true
        defer { starting = false }
        switch await launch() {
        case .failed(let message): return .failed(message)
        case .alreadyRunning: return .cancelled
        case .started(let epoch): return await outcome(after: epoch)
        }
    }

    private enum Launch {
        /// 带着启动前的 `offlineEpoch`：这次启动离开离线后是它加一。
        case started(Int)
        /// 已经在连接、运行（别处启动的）：不算这一次的。
        case alreadyRunning
        case failed(String)
    }

    /// 启动前的准备和 `startVPNTunnel`。只有这一段是 `busy`：之后等结果期间照样可以取消。
    private func launch() async -> Launch {
        busy = true
        defer { busy = false }
        disconnectError = nil
        // 等已经受理的配置改动、预选都写完。还有没保存成功的就先报错，不带着旧的选择启动；再按一次才启动
        if let changed = await configChanges?.value, !changed {
            // 只拦一次：再按就用现在的配置启动
            configChanges = nil
            return .failed("上一次改动配置没有成功，这次没有启动；再按一次用现在选中的配置启动")
        }
        await commits?.value
        await ruleSets.stopOfflineUpdate()
        var failed: [String] = []
        // 这一轮用的就是这一份配置，之后每一步都和它核对
        let digest: Data?
        do {
            digest = try GroupPreview.currentDigest()
        } catch {
            return .failed("读不出配置文件，没有启动：\(error.localizedDescription)")
        }
        if !failedCommits.isEmpty {
            failed = failedCommits.filter { $0.applies(to: digest) }.map(\.key.title)
            failedCommits.removeAll { $0.applies(to: digest) }
        }
        if !failed.isEmpty {
            return .failed("\(failed.joined(separator: "、")) 的选择没能保存，这次没有启动；再按一次照原来的选择启动")
        }
        errorLookup?.cancel()
        do {
            let profile = try await savedManager() ?? NETunnelProviderManager()
            switch profile.connection.status {
            case .invalid, .disconnected:
                break
            default:
                bind(profile)
                return .alreadyRunning
            }
            let proto = (profile.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = AppGroup.providerID
            proto.serverAddress = "Scepter"
            proto.includeAllNetworks = false
            profile.protocolConfiguration = proto
            profile.localizedDescription = "Scepter"
            profile.isEnabled = true
            try await profile.saveToPreferences()
            try await profile.loadFromPreferences()
            bind(profile)
            loaded = true
            profileError = nil
            let epoch = offlineEpoch
            try profile.connection.startVPNTunnel()
            updateStatus()
            return .started(epoch)
        } catch {
            if let connection = manager?.connection { fetchDisconnectError(connection) }
            return .failed(error.localizedDescription)
        }
    }

    /// 等 `startVPNTunnel` 之后的结果。按"离开离线的那一段"（`offlineEpoch` 是 `epoch + 1`）认这次启动，不认连接对象：
    /// 保存 VPN 配置可能让系统通知重读、换掉连接对象，但还是这一次启动。
    /// 连上了；回到离线（这次结束了，向系统读断开的原因；自己停的不算失败）；或者过了 10 秒还没离开离线（系统没受理）。
    /// 连接中不设期限：那一段由系统和扩展负责，自己判超时会报出失败、隧道却随后连上了。调用的任务取消了就不再等。
    private func outcome(after epoch: Int) async -> StartOutcome {
        let attempt = epoch + 1
        let deadline = ContinuousClock.now + .seconds(10)
        let timer = Task { [weak self] in
            try? await Task.sleep(until: deadline, clock: .continuous)
            self?.wake()
        }
        defer { timer.cancel() }
        while true {
            if Task.isCancelled || offlineEpoch > attempt { return .cancelled }  // 不等了；之后又有一段在线，不是这次的
            if connectedEpoch == attempt { return .connected }
            if offlineEpoch == attempt {
                if offline { break }
            } else if ContinuousClock.now >= deadline {
                updateStatus()
                if offlineEpoch == epoch { break }
                continue
            }
            await withTaskCancellationHandler {
                await withCheckedContinuation { waiters.append($0) }
            } onCancel: {
                Task { @MainActor [weak self] in self?.wake() }
            }
        }
        if stoppedEpoch == attempt { return .cancelled }
        do {
            try await manager?.connection.fetchLastDisconnectError()
            return .failed("启动失败，系统没有给出原因")
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    func stop() {
        guard let connection = manager?.connection else { return }
        stoppedEpoch = offlineEpoch
        connection.stopVPNTunnel()
        updateStatus()
    }

    /// 让运行中的隧道换上磁盘上的配置，不用重新连接（docs/design/reload.md）。没换成时原来的照常运行，原因在 `applyError`。
    /// 排在之前点的切换后面：它们属于现在这次运行，换上以后运行就换了。
    func applyConfig() {
        guard !applying, !busy, status == .connected, case .live(let run)? = policy?.origin else { return }
        applying = true
        applyError = nil
        enqueue { [weak self] in
            guard let self else { return }
            self.applyError = await self.reload(run)
            self.applying = false
        }
    }

    /// 返回没换成的原因。
    private func reload(_ run: UUID) async -> String? {
        if let changed = await configChanges?.value, !changed { return "上一次改动配置没有成功" }
        do {
            guard try GroupPreview.currentDigest() != nil else { return "还没有导入配置" }
        } catch {
            return "读不出配置文件：\(error.localizedDescription)"
        }
        guard await ready(for: run) else { return "没和扩展同步上，下拉重试" }
        do {
            _ = try await request(.reload, run: run, timeout: 180)
        } catch let failure as TunnelFailure {
            switch failure.kind {
            case .restartRequired: return "\(failure.message)。重新连接后使用"
            case .transport:
                // 结果未知：重读一次就知道换没换
                scheduleRefresh("reload")
                return "不确定换上了没有：\(failure.message)"
            case .staleConfiguration: recoverStale()
            default: break
            }
            return failure.message
        } catch {
            return error.localizedDescription
        }
        // 已经是新的一次运行：由校准换过去
        scheduleRefresh("reload")
        return nil
    }

    /// 配置改过了：重读列表。没运行时也重新预览；运行中仍显示扩展正在用的分组。
    func configurationsChanged() {
        readConfig()
        if target == .preview { scheduleRefresh("config") }
    }

    private func readConfig() {
        do {
            let listing = try ConfigurationLibrary.load()
            configs = listing.items
            config = listing.items.first { $0.id == listing.current }
            configError = listing.error
        } catch {
            configs = []
            config = nil
            configError = error.localizedDescription
        }
    }

    /// 导入成新的一份。还没有选中的就选中它，有就不动。
    func importConfig(_ url: URL, name: String) async {
        await changeConfigs { gate in try ConfigurationLibrary.add(url, name: name, gate: gate) }
    }

    /// 用文件换掉一份的内容。隧道正用着它时不自动换上（`importedWhileRunning`）。
    func replaceConfig(_ item: Configuration, with url: URL) async {
        await changeConfigs { gate in try ConfigurationLibrary.replace(item.id, with: url, gate: gate) }
    }

    /// 选中一份。隧道连着时马上换上，不用重新连接。
    func selectConfig(_ item: Configuration) async {
        guard !applying, item.id != config?.id else { return }
        applyError = nil
        let selected = await changeConfigs { gate in try ConfigurationLibrary.select(item.id, gate: gate) }
        // 等的时候又选了别的：由那一次换
        if selected, config?.id == item.id { applyConfig() }
    }

    func renameConfig(_ item: Configuration, to name: String) async {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name != item.name else { return }
        guard !configs.contains(where: { $0.name == name }) else {
            configError = "已经有一份配置叫「\(name)」"
            return
        }
        await changeConfigs { _ in try ConfigurationLibrary.rename(item.id, to: name) }
    }

    /// 删掉一份。删的是选中的，就选中剩下的第一份。
    func deleteConfig(_ item: Configuration) async {
        guard canDelete(item) else { return }
        let next = configs.first { $0.id != item.id }?.id
        await changeConfigs { gate in try ConfigurationLibrary.delete(item.id, next: next, gate: gate) }
    }

    /// 改动配置，排在之前的改动后面，做完重读列表。返回成不成功，没成的原因在 `configError`。
    @discardableResult
    private func changeConfigs(_ work: @escaping @Sendable (LockGate) throws -> Void) async -> Bool {
        let previous = configChanges
        let task = Task { [weak self] () -> Bool in
            _ = await previous?.value
            let result = await withBackgroundTime(work)
            self?.configurationsChanged()
            guard case .failure(let error) = result else { return true }
            self?.configError = error.localizedDescription
            return false
        }
        configChanges = task
        return await task.value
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
    /// 返回这次刷新的编号：之后结束的刷新（`refreshed`）编号都不比它小。
    @discardableResult
    private func scheduleRefresh(_ reason: String) -> Int {
        cancelRefresh()
        let id = refreshID
        // 后台不刷新，回到前台时 resume 会刷新。在那之前显示的不算同步上（在线命令等着，见 ready(for:)）
        guard active else {
            if sync == .synced { sync = .syncing }
            return id
        }
        guard let target else {
            sync = .idle
            return id
        }
        sync = .syncing
        refreshTask = Task { [weak self] in
            switch target {
            case .preview: await self?.refreshPreview(id: id)
            case .live: await self?.refreshLive(id: id, reason: reason)
            }
        }
        return id
    }

    private func refreshPreview(id: Int) async {
        // 取消不会阻止任务开始，自己先看一眼还算不算数
        guard id == refreshID, active else { return }
        let result = await withBackgroundTime { gate in try GroupPreview.compute(gate: gate) }
        // 期间又有新的刷新、或者不再是离线了，这份就过时了
        guard id == refreshID, offline else { return }
        defer { refreshed(id) }
        switch result {
        case .success(let snapshot):
            let origin = PolicySnapshot.Origin.preview(snapshot.digest)
            if policy?.origin.isLive != false {
                // 从在线（或者什么都没有）换到预览：在线的提示不再适用
                choiceErrors = [:]
            }
            if policy?.origin != origin {
                // 换了来源（比如换了配置）：这边的测速、待确认的选择、切换的错误都不适用了
                probing = [:]
                pendingChoices = [:]
                choiceErrors = [:]
            }
            unsaved = []
            policy = PolicySnapshot(
                groups: snapshot.groups, mode: snapshot.mode, origin: origin, live: nil, problems: snapshot.problems
            )
            previewInputs = snapshot.inputs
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
                refreshed(id)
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
                refreshed(id)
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
            // 新的一次运行：上一次的测速、没保存的提示、操作错误都不适用了；
            // 新的点击不排在上一次运行没发完的命令后面（它们轮到时会因为运行不对而放弃）
            commands = nil
            probing = [:]
            pendingChoices = [:]
            unsaved = []
            choiceErrors = [:]
        }
        policy = PolicySnapshot(groups: snapshot.groups, mode: snapshot.mode, origin: origin, live: snapshot, problems: .none)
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
        let key = choice.key
        // 同一项已经在等同样的选择：不重复发（B → C → B 照常发）
        if let pending = pendingChoices[key], pending.origin == origin, sameTag(pending.choice.target, choice.target) { return }
        choiceToken += 1
        let token = choiceToken
        // 上一次点击已经生效、在等读的，或者它自己带着的退路，带到这一次：这次失败时回到磁盘上已经是的那个
        let previous = pendingChoices[key].flatMap { $0.origin == origin ? $0 : nil }
        let fallback = previous.flatMap { entry in
            entry.confirmedBy.map { PendingChoice.Fallback(choice: entry.choice, confirmedBy: $0) } ?? entry.fallback
        }
        pendingChoices[key] = PendingChoice(choice: choice, token: token, origin: origin, fallback: fallback)
        switch origin {
        case .live(let run):
            // 点击之前受理的离线预选先写完：否则它迟到的写入会盖掉这次在线切换保存的
            let pending = commits
            let epoch = offlineEpoch
            enqueue { [weak self] in
                await pending?.value
                await self?.send(choice, token: token, run: run, epoch: epoch)
            }
        case .preview(let digest):
            // 生成这一行的那份输入，点击时就取定
            guard let digest, let inputs = previewInputs, inputs.digest == digest else {
                return settle(choice, token: token, .failed)
            }
            let epoch = offlineEpoch
            let previous = commits
            commits = Task { [weak self] in
                await previous?.value
                await self?.commit(choice, token: token, inputs: inputs, epoch: epoch)
            }
        }
    }

    /// 一次点击有结果了。只有这一项最新的点击能决定界面显示什么；较早的点击写进去了、还在等读的，记成最新这次的退路。
    private func settle(_ choice: PolicyChoice, token: Int, _ result: Settlement) {
        let key = choice.key
        guard var entry = pendingChoices[key] else { return }
        guard entry.token == token else {
            switch result {
            case .confirmedBy(let refresh): entry.fallback = .init(choice: choice, confirmedBy: refresh)
            case .applied: entry.fallback = nil  // 确认的状态已经是它了
            case .failed: return
            }
            pendingChoices[key] = entry
            return
        }
        switch result {
        case .applied:
            pendingChoices[key] = nil
        case .confirmedBy(let refresh):
            entry.confirmedBy = refresh
            entry.fallback = nil
            pendingChoices[key] = entry
        case .failed:
            pendingChoices[key] = entry.fallback.map {
                PendingChoice(choice: $0.choice, token: token, origin: entry.origin, confirmedBy: $0.confirmedBy)
            }
        }
    }

    /// 编号 `id` 的刷新结束了：在它之前（含）开始等的都有了结果。读成功是确认的状态，读失败就显示原来的
    /// （旧的，页面上提示没同步上），不一直按点击显示。
    private func refreshed(_ id: Int) {
        var waiting: [PolicyChoice.Key: PendingChoice] = [:]
        for (key, var entry) in pendingChoices {
            if let refresh = entry.confirmedBy, refresh <= id { continue }
            if let fallback = entry.fallback, fallback.confirmedBy <= id { entry.fallback = nil }
            waiting[key] = entry
        }
        pendingChoices = waiting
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

    /// 同步状态、前后台、隧道状态、连接对象变了：叫醒等着的（排队的命令、启动的结果），它们自己再看一遍。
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
    private func send(_ choice: PolicyChoice, token: Int, run: UUID, epoch: Int) async {
        let key = choice.key
        // 轮到它时显示的已经不是这次运行：丢掉；同一次运行但没同步上：不发，告诉用户
        guard await ready(for: run) else {
            settle(choice, token: token, .failed)
            // 没发出去。换了运行就不说（页面已经是另一份了）；还是这次运行就说清楚为什么
            guard policy?.origin == .live(run) else { return }
            choiceErrors[key] = status == .connected
                ? "没有切换到 \(choice.target)：没和扩展同步上，下拉重试"
                : "没有切换到 \(choice.target)：隧道已经不在运行"
            return
        }
        // 这次运行用的配置：保存成功时按它清掉之前的保存失败记录（回复里不一定带快照）
        let digest = policy?.live?.run.configDigest
        do {
            let result = try await request(choice.command, run: run, timeout: 10)
            guard case .selected(let snapshot, let saveError) = result else {
                throw TunnelFailure(.unsupported, "扩展的回复不对，重新连接一次 VPN")
            }
            // 快照可能已经被更新的盖过（丢掉），但切换、保存的结果属于这次操作，照样处理
            if let snapshot { apply(snapshot, establishing: false) }
            // 已经写进文件：界面换了也要清（回复晚到时可能已经是离线预览了）
            if saveError == nil {
                clearFailedCommits(key, digest: snapshot?.run.configDigest ?? digest, before: epoch)
            }
            guard policy?.origin == .live(run) else { return }
            choiceErrors[key] = nil
            unsaved.removeAll { $0.key == key }
            if let saveError { unsaved.append(UnsavedSelection(key: key, message: saveError)) }
            if snapshot == nil {
                // 切换生效了但没拿到快照：校准一次，读到了再撤掉待确认的选择
                settle(choice, token: token, .confirmedBy(scheduleRefresh("select")))
            } else {
                // 快照已经采用：和撤掉待确认的选择在同一次更新里，界面直接是确认的状态
                settle(choice, token: token, .applied)
                // 外层自动分组由内核异步重新算；换模式的回复已经是确定的
                if case .member = choice { followUp(run: run) }
            }
        } catch {
            guard policy?.origin == .live(run) else { return settle(choice, token: token, .failed) }
            let failure = error as? TunnelFailure ?? TunnelFailure(.transport, error.localizedDescription)
            switch failure.kind {
            case .unsent, .staleConfiguration:
                // 没发出去：肯定没执行
                settle(choice, token: token, .failed)
                choiceErrors[key] = "切换没有发出去：\(failure.message)"
                if failure.kind == .staleConfiguration { recoverStale() }
            case .transport:
                // 结果未知：不重发（可能盖掉之后的操作），重新读一次让界面是真实状态。读到的只能说明现在选中了谁，
                // 不能说明保存了没有
                choiceErrors[key] = "不确定切换有没有生效：\(failure.message)"
                settle(choice, token: token, .confirmedBy(scheduleRefresh("select")))
            default:
                // 被拒绝（运行换了、参数不对、内核拒绝）：肯定没生效，马上回到确认的状态，再读一次
                settle(choice, token: token, .failed)
                choiceErrors[key] = failure.message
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
    private func commit(_ choice: PolicyChoice, token: Int, inputs: KernelInputs, epoch: Int) async {
        let key = choice.key
        let digest = inputs.digest
        guard offline, epoch == offlineEpoch else { return settle(choice, token: token, .failed) }
        let result = await withBackgroundTime { gate in
            try GroupPreview.commit(choice, inputs: inputs, gate: gate)
        }
        // 结果回来时还是点击时那份预览（同一段离线、同一份配置）才在界面上说
        let current = offline && epoch == offlineEpoch && policy?.origin == .preview(digest)
        switch result {
        case .success:
            clearFailedCommits(key, digest: digest)
            guard current else { return settle(choice, token: token, .failed) }
            choiceErrors[key] = nil
            // 写进去了：重新预览，读到了再撤掉待确认的选择（之前就开始的预览读不到这次写的）
            settle(choice, token: token, .confirmedBy(scheduleRefresh("commit")))
        case .failure(let error as GroupPreview.ConfigChanged):
            // 没写：配置换了，这次点击不算数，也不改之前的失败记录
            settle(choice, token: token, .failed)
            if current {
                choiceErrors[key] = error.localizedDescription
                scheduleRefresh("commit")
            }
        case .failure(let error):
            // 读写文件失败：保留现在的预览（重读也可能失败，失败时会显示默认项，看起来像选择丢了）
            // 同一项、同一份配置只记一条（记最新的这次点击）
            settle(choice, token: token, .failed)
            failedCommits.removeAll { $0.key == key && $0.digest == digest }
            failedCommits.append(FailedCommit(key: key, digest: digest, epoch: epoch))
            if current { choiceErrors[key] = error.localizedDescription }
        }
    }

    /// 一项保存成功了：之前同一项保存失败的记录不再拦启动（`digest` 是这次保存对应的配置，
    /// 只对按配置记的分组选择有意义）。`before`：只清这一段离线之前点的，之后点的失败照样算数。
    private func clearFailedCommits(_ key: PolicyChoice.Key, digest: Data?, before: Int = .max) {
        failedCommits.removeAll { $0.key == key && $0.applies(to: digest) && $0.epoch < before }
    }

    /// 测一轮分组，或者只测一个成员（docs/design/policy-ui.md 2.4）。`origin` 是渲染这个按钮时的。
    /// 测速请求排在之前点的切换后面发出（否则可能测到切换前的节点），发出去就放行后面的命令：
    /// 扩展等内核测完才回复，一轮要几秒到几十秒，不能挡住切换。
    func probe(_ target: ProbeTarget, origin: PolicySnapshot.Origin) {
        guard canProbe, policy?.origin == origin, case .live(let run) = origin else { return }
        guard probing[target] == nil else { return }
        probeToken += 1
        let token = probeToken
        probing[target] = token
        // 已经是别的一次测速、或者换了数据（转圈被清掉了）：不再动它
        let current = { [weak self] in self?.probing[target] == token }
        let finish = { [weak self] in if current() { self?.probing[target] = nil } }
        enqueue { [weak self] in
            guard let self, current() else { return }
            guard await self.ready(for: run), current() else { return finish() }
            self.post(target.command, run: run, timeout: 120) { [weak self] result in
                guard let self else { return }
                // 不管结果如何这次测速都结束了。中断、出错、超时不另外报错：内核没发布，成员照旧显示之前的
                finish()
                switch result {
                case .success(.groups(let snapshot)):
                    // 测完：回复里是测完后取的快照，新结果一起到。可能已经被更新的盖过（丢掉）
                    self.apply(snapshot, establishing: false)
                case .failure(let failure) where failure.kind == .staleRun:
                    // 扩展已经是另一次运行了：校准一次（不重发）
                    if self.policy?.origin == .live(run) { self.scheduleRefresh("probe") }
                case .failure(let failure) where failure.kind == .staleConfiguration:
                    self.recoverStale()
                default:
                    break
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
