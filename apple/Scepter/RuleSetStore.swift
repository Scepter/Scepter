import Foundation

/// 规则集页的数据（docs/design/rule-set.md 7.5）。隧道连着时看、更新的是扩展里正在用的，更新好马上生效；
/// 没在运行时看、更新的是磁盘上的，下次启动用。连接中、断开中两边都不碰，留着上一次的。所有窗口共用一个。
@MainActor
final class RuleSetStore: ObservableObject {
    /// 现在显示的是谁的。
    private enum Source: Equatable {
        /// 扩展的这一次运行。
        case live(UUID)
        /// 磁盘上的，按这份配置（内容的摘要）。
        case disk(Data?)
    }

    @Published private(set) var items: [RuleSetState] = []
    /// 没读到。
    @Published private var readError: String?
    /// 没能开始更新，或者离线更新整个没做成。留到下一次操作、重新打开页面。
    @Published private var actionError: String?
    @Published private var source: Source?

    private unowned let vpn: TunnelController
    private lazy var poller = Poller(every: .seconds(1)) { [weak self] in await self?.poll() }
    /// 磁盘上的可能变了（扩展更新过）：页面刚打开、刚回到前台时要重读。
    private var diskStale = true
    /// 发给扩展的请求的编号，和最近用上的回复是哪一个的：轮询和更新命令同时在途，早发的晚到了不能盖掉新的。
    private var sent = 0
    private var applied = 0
    /// 正在进行的离线更新。
    private var offlineUpdate: OfflineUpdate?

    init(vpn: TunnelController) {
        self.vpn = vpn
    }

    /// 页面的 `.task` 里调，见 `Poller.watch`。
    func watch() async {
        diskStale = true
        actionError = nil
        await poller.watch()
    }

    var error: String? { actionError ?? readError }

    /// 读过至少一次了：之前不能说配置里没有。
    var loaded: Bool { source != nil }

    var canUpdate: Bool {
        switch source {
        case .live: vpn.status == .connected
        case .disk: vpn.confirmedOffline && !vpn.busy && offlineUpdate == nil
        case nil: false
        }
    }

    /// 更新一份，nil 是全部。
    func update(_ tag: String?) {
        guard canUpdate, let source else { return }
        actionError = nil
        switch source {
        case .live(let run):
            Task { await updateLive(tag, run: run) }
        case .disk(let digest):
            for i in items.indices where tag == nil || sameTag(items[i].tag, tag!) { items[i].updating = true }
            offlineUpdate = OfflineUpdate(tag, digest: digest) { [weak self] result in
                guard let self else { return }
                self.offlineUpdate = nil
                if case .failure(let failure) = result {
                    self.actionError = failure.localizedDescription
                    // 做完的那些已经存下了
                    self.diskStale = true
                    self.poller.poke()
                } else {
                    self.show(result)
                }
            }
        }
    }

    /// 启动隧道之前：离线更新和扩展会同时改磁盘上的，停下来、等它做完。已经下载好的照样留着。
    func stopOfflineUpdate() async {
        await offlineUpdate?.stop()
    }

    // MARK: 读

    /// 磁盘上还没下载过的有几份。读不出来当作不缺：真正的错误由扩展的启动报出来。
    static func missingOnDisk() async -> Int {
        let result = await withBackgroundTime { gate -> Int in
            guard let inputs = try KernelInputs.load(gate: gate) else { return 0 }
            return try inputs.withHandle { handle in
                try Scepter.ruleSets("读取规则集") { scepter_inputs_rule_sets(handle, &$0) }
            }.count { $0.size == nil }
        }
        return (try? result.get()) ?? 0
    }

    private func poll() async {
        guard vpn.isForeground else {
            diskStale = true
            return
        }
        if vpn.status == .connected {
            await send(.ruleSets, run: nil)
        } else if vpn.confirmedOffline, offlineUpdate == nil,
                  diskStale || source != .disk(vpn.config?.digest) {
            // 隧道没在运行，没有人会改磁盘上的：配置没换就不用再读
            diskStale = false
            show(await withBackgroundTime { gate in
                guard let inputs = try KernelInputs.load(gate: gate) else { return ([], nil) }
                let items = try inputs.withHandle { handle in
                    try ruleSets("读取规则集") { scepter_inputs_rule_sets(handle, &$0) }
                }
                return (items, inputs.digest)
            })
        }
    }

    private func updateLive(_ tag: String?, run: UUID) async {
        await send(.updateRuleSets(tag: tag), run: run)
        poller.poke()
    }

    private func send(_ command: TunnelCommand, run: UUID?) async {
        let epoch = vpn.connectionEpoch
        sent += 1
        let number = sent
        let result: Result<TunnelResult, Error>
        do {
            result = .success(try await vpn.request(command, run: run, timeout: 8))
        } catch {
            result = .failure(error)
        }
        // 等回复期间断开、重连过：不是现在这次连接的
        guard vpn.status == .connected, vpn.connectionEpoch == epoch, number > applied else { return }
        switch result {
        case .success(.ruleSets(let run, let items)):
            applied = number
            source = .live(run.id)
            self.items = items
            readError = nil
        case .success: readError = "扩展的回复不对，重新连接一次 VPN"
        case .failure(let failure) where command.mutates: actionError = failure.localizedDescription
        case .failure(let failure): readError = failure.localizedDescription
        }
    }

    private func show(_ result: Result<([RuleSetState], Data?), Error>) {
        // 期间开始连接了：接下来显示扩展的
        guard vpn.confirmedOffline else { return }
        switch result {
        case .success(let (items, digest)):
            source = .disk(digest)
            self.items = items
            readError = nil
        case .failure(let failure):
            // 当作读过了：不然每秒都会重读一次。换了配置、重开页面会再读
            source = .disk(vpn.config?.digest)
            readError = failure.localizedDescription
        }
    }
}

/// 一次离线更新：下载、检查、存盘都在内核里，这里只管在后台线程上跑和取消。
@MainActor
private final class OfflineUpdate {
    private let cancel = CancelHandle()
    private var task: Task<Void, Never>?

    init(
        _ tag: String?, digest: Data?,
        done: @escaping @MainActor (Result<([RuleSetState], Data?), Error>) -> Void
    ) {
        let cancel = cancel
        task = Task {
            let read = await withBackgroundTime { gate in try KernelInputs.load(gate: gate, cancel: cancel.handle) }
            let result = await Task.detached { () -> Result<([RuleSetState], Data?), Error> in
                Result {
                    guard let inputs = try read.get(), inputs.digest == digest else {
                        throw scepterError("配置换了，没有更新")
                    }
                    let items = try inputs.withHandle { handle in
                        try ruleSets("更新规则集") { scepter_inputs_update_rule_sets(handle, tag, cancel.handle, &$0) }
                    }
                    return (items, inputs.digest)
                }
            }.value
            done(result)
        }
    }

    func stop() async {
        cancel.fire()
        await task?.value
    }
}

/// `scepter_cancel_new` 的句柄，最后一个引用放掉时释放。
private final class CancelHandle: @unchecked Sendable {
    let handle = scepter_cancel_new()

    func fire() { scepter_cancel_fire(handle) }

    deinit { scepter_cancel_free(handle) }
}

private func ruleSets(
    _ what: String, _ call: (inout UnsafeMutablePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
) throws -> [RuleSetState] {
    var detail: UnsafeMutablePointer<CChar>?
    guard let json = call(&detail) else { throw rustFailure(what, detail) }
    defer { scepter_string_free(json) }
    return try RuleSetState.decode(json)
}
