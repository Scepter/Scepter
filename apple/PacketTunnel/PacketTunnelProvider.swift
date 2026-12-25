import NetworkExtension

private final class TunnelRun {
    weak var provider: PacketTunnelProvider?
    /// 这一轮已经结束（启动失败、被停止）：后台队列上还没开始的准备就不做了（它会换上下载好的规则集，有写盘的副作用）。
    private let lock = NSLock()
    private var ended = false
    /// 结束时触发：正在等锁、下载规则集的准备尽快退出。
    /// 准备的闭包强持有这一轮，句柄在准备返回之前不会被释放。
    let cancel = scepter_cancel_new()
    /// 准备好的内核只由这一轮持有：启动时取走，结束时放掉。系统迟迟不回调网卡设置时，也不会让它留在系统的闭包里。
    /// 只在生命周期队列上读写。
    var prepared: PreparedKernel?
    /// 内核运行期间的包流。只在生命周期队列上读写。
    var packets: PacketLink?

    init(_ provider: PacketTunnelProvider) {
        self.provider = provider
    }

    deinit {
        scepter_cancel_free(cancel)
    }

    var isEnded: Bool { lock.withLock { ended } }

    /// 在生命周期队列上调用。
    func end() {
        lock.withLock { ended = true }
        scepter_cancel_fire(cancel)
        prepared = nil
    }
}

private let rustExit: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = {
    context, message in
    guard let context else { return }
    let run = Unmanaged<TunnelRun>.fromOpaque(context).takeUnretainedValue()
    let reason = message.map { String(cString: $0) } ?? "内核意外退出"
    run.provider?.kernelExited(run, message: reason)
}

/// 等测速测完再回复 App 的 `.probe`（docs/design/policy-ui.md 2.4）。
private final class ProbeReply {
    /// 参数是内核报告的这一轮测完没有。在扩展的队列上调。
    let done: (Bool) -> Void

    init(_ done: @escaping (Bool) -> Void) {
        self.done = done
    }
}

/// 内核测完一轮（ok 为 1）或者中断时调，正好一次。在内核的线程上：只投递出去，由 `done` 回到扩展的队列。
private let rustProbeDone: @convention(c) (UnsafeMutableRawPointer?, Int32) -> Void = { context, ok in
    guard let context else { return }
    let probe = Unmanaged<ProbeReply>.fromOpaque(context).takeRetainedValue()
    probe.done(ok == 1)
}

/// 等重载做完再回复 App 的 `.reload`。
private final class ReloadReply {
    /// 参数是新配置的摘要，或者没换成的原因。在内核的线程上调。
    let done: (Result<Data, TunnelFailure>) -> Void

    init(_ done: @escaping (Result<Data, TunnelFailure>) -> Void) {
        self.done = done
    }
}

/// 内核重载完（换上了，或者没换成）时调，正好一次。在内核的线程上：指针只在这里有效，复制了再投递出去。
private let rustReloadDone: @convention(c) (
    UnsafeMutableRawPointer?, Int32, UnsafePointer<UInt8>?, UnsafePointer<CChar>?
) -> Void = { context, status, digest, message in
    guard let context else { return }
    let reload = Unmanaged<ReloadReply>.fromOpaque(context).takeRetainedValue()
    if UInt32(bitPattern: status) == SCEPTER_RELOADED.rawValue, let digest {
        return reload.done(.success(Data(bytes: digest, count: 32)))
    }
    let restart = UInt32(bitPattern: status) == SCEPTER_RELOAD_RESTART.rawValue
    let reason = message.map { String(cString: $0) } ?? "没有给出原因"
    reload.done(.failure(TunnelFailure(restart ? .restartRequired : .kernel, reason)))
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum State {
        case idle
        case starting(TunnelRun, (Error?) -> Void)
        case running(Unmanaged<TunnelRun>, OpaquePointer, RunInfo)
    }

    private let queue = DispatchQueue(label: "com.zayrick.scepter.tunnel.lifecycle", qos: .userInitiated)
    private let log = TunnelLog.shared
    /// 这个扩展进程的身份：日志缓冲属于进程，App 靠它知道游标还能不能接着用（TunnelResult.logs）。
    private static let process = UUID()
    /// 一次回复最多几条连接、几条日志（docs/design/connections.md 第 6 节）。
    private static let connectionPage = 64
    private static let logPage = 500
    private var state = State.idle
    /// 这次运行里取过的快照数（docs/design/app-ipc.md 3.2）。只在队列上改。
    private var revision: UInt64 = 0
    /// 受理了一次重载、还没有结果。内核可能已经换上了，`RunInfo` 还是旧的。只在队列上改。
    private var reloading = false
    /// 内核运行期间监控默认网卡，每次更新都告诉内核。
    private var network: DefaultNetworkMonitor?
    /// 配置里有 `ssid` 规则时，读 Wi-Fi 的名字告诉内核。
    private var wifiName: WiFiName?
    #if BENCH
    /// 性能测试的采样（见 Bench/StatsSampler.swift），只在有 perf.json 时有。
    private var sampler: StatsSampler?
    #endif

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async { [self] in
            guard case .idle = self.state else {
                let error = scepterError("隧道已在启动或运行中")
                self.log.write(SCEPTER_LOG_ERROR, error.localizedDescription)
                completionHandler(error)
                return
            }
            let run = TunnelRun(self)
            self.state = .starting(run, completionHandler)
            #if BENCH
            self.log.install(filter: PerfSettings.load()?.log)
            #else
            self.log.install()
            #endif
            // 读输入：配置、分组选择和出站模式在同一次持锁里取定，之后不再读盘（docs/design/storage.md 第 5 节）：
            // App 在这之前提交的选择这一轮就生效，之后提交的留给下一轮。
            // 准备：整份检查、建好内核，有远程规则集还没下载过时先下载（docs/design/rule-set.md 7.4）。
            // 要等锁、可能要等下载：不占生命周期队列。结果回到队列上，这一轮还在启动才接着走；
            // 设置好网卡后启动的就是这一份
            DispatchQueue.global(qos: .userInitiated).async { [weak self, weak run] in
                guard let run, !run.isEnded else { return }
                let prepared = Result { () throws -> (kernel: PreparedKernel, digest: Data) in
                    guard let inputs = try KernelInputs.load(cancel: run.cancel) else {
                        throw scepterError("还没有导入配置")
                    }
                    let digest = inputs.digest
                    return (try PreparedKernel(inputs, cancel: run.cancel), digest)
                }
                guard let self else { return }
                self.queue.async { [weak run] in
                    guard let run, case .starting(let current, _) = self.state, current === run else { return }
                    do {
                        let (kernel, digest) = try prepared.get()
                        run.prepared = kernel
                        self.applySettings(try kernel.settings.networkSettings(), to: run, digest: digest)
                    } catch {
                        self.failStart(run, error: error)
                    }
                }
            }
        }
    }

    private func applySettings(_ settings: NEPacketTunnelNetworkSettings, to run: TunnelRun, digest: Data) {
        setTunnelNetworkSettings(settings) { [weak self, weak run] error in
            guard let self, let run else { return }
            self.queue.async {
                self.settingsApplied(to: run, digest: digest, error: error)
            }
        }
        // 系统若一直没有回调，让这次启动也能以可诊断的错误结束。
        queue.asyncAfter(deadline: .now() + 30) { [weak self, weak run] in
            guard let run else { return }
            self?.failStart(run, error: scepterError("等待系统应用隧道网络设置超时（30 秒）"))
        }
    }

    private func settingsApplied(to run: TunnelRun, digest: Data, error: Error?) {
        guard case .starting(let current, let completion) = state, current === run, let prepared = run.prepared else {
            return
        }
        // 不管成不成功都取走了，这一轮不再持有它
        run.prepared = nil
        do {
            if let error { throw scepterError("应用隧道网络设置失败，\(error.localizedDescription)") }
            // 包经公开的 NEPacketTunnelFlow 收发（PacketFlow.swift）。两个上下文都保留到 scepter_stop 返回之后
            let pump = PacketPump(flow: packetFlow)
            let packetContext = Unmanaged.passRetained(pump)
            var callbacks = pump.callbacks(context: packetContext.toOpaque())
            let context = Unmanaged.passRetained(run)
            var detail: UnsafeMutablePointer<CChar>?
            var port: OpaquePointer?
            let started = withExtendedLifetime(prepared) {
                scepter_start(prepared.handle, &callbacks, rustExit, context.toOpaque(), &port, &detail)
            }
            guard let instance = started else {
                context.release()
                packetContext.release()
                throw rustFailure("启动内核", detail)
            }
            // 启动成功时一定给了数据面句柄（scepter.h）
            let link = PacketLink(pump: pump, context: packetContext, port: port!)
            run.packets = link
            pump.start(port: link.port)
            state = .running(context, instance, RunInfo(id: UUID(), started: Date(), configDigest: digest))
            revision = 0
            reloading = false
            log.write(SCEPTER_LOG_INFO, "隧道已启动")
            watchNetwork(run, instance: instance)
            #if BENCH
            if let perf = pump.perf {
                sampler = StatsSampler(settings: perf, queue: queue) { [weak self] in
                    guard let self, case .running(_, let instance, _) = self.state else { return nil }
                    var detail: UnsafeMutablePointer<CChar>?
                    guard let json = scepter_stats(instance, &detail) else {
                        scepter_string_free(detail)
                        return nil
                    }
                    defer { scepter_string_free(json) }
                    return String(cString: json)
                } failed: { [weak self] reason in
                    self?.log.write(SCEPTER_LOG_WARN, reason)
                }
                if sampler != nil {
                    log.write(SCEPTER_LOG_INFO, "性能采样已开启，\(perf.reader)，每 \(perf.interval) 秒写一次 \(PerfSettings.output)")
                } else {
                    log.write(SCEPTER_LOG_WARN, "性能采样没开起来：打不开 \(PerfSettings.output)")
                }
            }
            #endif
            completion(nil)
        } catch {
            failStart(run, error: error)
        }
    }

    /// 监控默认网卡和 Wi-Fi 的名字，都交给内核判断（docs/design/network-change.md）。在生命周期队列上调用。
    private func watchNetwork(_ run: TunnelRun, instance: OpaquePointer) {
        watchWiFi(run, instance: instance)
        network = DefaultNetworkMonitor(queue: queue) { [weak self, weak run] interface in
            guard let self, self.isCurrent(run) else { return }
            scepter_path_updated(instance, UInt32(interface?.index ?? 0))
            self.wifiName?.pathUpdated(interface)
        }
    }

    /// 现在运行的还是不是 `run`。迟到的回调不能碰已经停掉的内核：它停止时 state 就变了，下一轮是另一个 run。
    private func isCurrent(_ run: TunnelRun?) -> Bool {
        guard let run, case .running(let current, _, _) = state else { return false }
        return current.takeUnretainedValue() === run
    }

    /// 配置里有 `ssid` 规则、还没在读 Wi-Fi 的名字时开始读。启动后、每次重载后各看一次。
    private func watchWiFi(_ run: TunnelRun, instance: OpaquePointer) {
        guard wifiName == nil, scepter_uses_ssid(instance) else { return }
        var known: Bool?
        wifiName = WiFiName(queue: queue) { [weak self, weak run, log] name in
            guard let self, self.isCurrent(run) else { return }
            // 名字不进日志：日志可能会发给别人。只在变了时记
            if known != (name != nil) {
                known = name != nil
                log.write(SCEPTER_LOG_INFO, name == nil
                    ? "现在没有 Wi-Fi 的名字，ssid 规则都不命中" : "读到了 Wi-Fi 的名字")
            }
            scepter_set_ssid(instance, name)
        }
    }

    /// 睡眠期间系统可能没有通知：醒来再看一次。
    override func wake() {
        queue.async { self.network?.refresh() }
    }

    private func failStart(_ run: TunnelRun, error: Error) {
        guard case .starting(let current, let completion) = state, current === run else { return }
        run.end()
        state = .idle
        scepter_set_logger(nil, nil, nil, 0)
        log.write(SCEPTER_LOG_ERROR, "启动失败，\(error.localizedDescription)")
        log.flush()
        completion(error as NSError)
    }

    private func stopKernel() {
        guard case .running(let context, let instance, _) = state else { return }
        state = .idle
        network?.cancel()
        network = nil
        wifiName = nil
        #if BENCH
        sampler?.stop()
        sampler = nil
        #endif
        // 停止顺序见 scepter.h：先停止读、确认没有在交的包，内核再关掉包流、停下来；
        // scepter_stop 返回后不会再有任何回调，这时才释放数据面句柄和传给 Rust 的上下文。
        let run = context.takeUnretainedValue()
        run.packets?.stop()
        scepter_stop(instance)
        run.packets?.release()
        run.packets = nil
        context.release()
        scepter_set_logger(nil, nil, nil, 0)
    }

    fileprivate func kernelExited(_ run: TunnelRun, message: String) {
        // Rust 线程只投递消息。即使回调早于 scepter_start 返回，这里也会在句柄就位后执行。
        queue.async {
            guard case .running(let context, _, _) = self.state, context.takeUnretainedValue() === run else { return }
            self.log.write(SCEPTER_LOG_ERROR, "内核退出，\(message)")
            self.stopKernel()
            self.log.flush()
            self.cancelTunnelWithError(scepterError(message))
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        // 和启动、停止在同一个串行队列上：scepter_groups / scepter_select 不能和 scepter_stop 同时调用。
        // 每条消息正好回复一次，出错也回复（docs/design/app-ipc.md 第 4 节）
        queue.async {
            // 先解最小信封：版本不同、正文解不开时也能带着 id 回复
            let envelope = try? JSONDecoder().decode(TunnelEnvelope.self, from: messageData)
            let fail = { (message: String) in
                self.log.write(SCEPTER_LOG_WARN, "拒绝 App 的请求：\(message)")
                completionHandler?(Self.encode(TunnelReply(
                    id: envelope?.id ?? 0, result: .failure(TunnelFailure(.unsupported, message))
                )))
            }
            guard let envelope, envelope.version == TunnelIPC.version else {
                return fail("App 和扩展的版本不同，重新连接一次 VPN")
            }
            let request: TunnelRequest
            do {
                request = try JSONDecoder().decode(TunnelRequest.self, from: messageData)
            } catch {
                return fail("请求的格式不对：\(error.localizedDescription)")
            }
            let reply = { (result: TunnelResult) -> Void in
                completionHandler?(Self.encode(TunnelReply(id: request.id, result: result)))
            }
            do {
                try self.handle(request, reply: reply)
            } catch let failure as TunnelFailure {
                if failure.kind == .staleRun {
                    self.log.write(SCEPTER_LOG_WARN, "拒绝 App 的请求 \(request.id)（\(request.command.name)）：\(failure.message)")
                }
                reply(.failure(failure))
            } catch {
                reply(.failure(TunnelFailure(.kernel, error.localizedDescription)))
            }
        }
    }

    private static func encode(_ reply: TunnelReply) -> Data? {
        try? JSONEncoder().encode(reply)
    }

    /// 处理一个请求，用 `reply` 回复（测速测完才回复）。不能执行时抛 `TunnelFailure`，由调用方回复。在队列上调。
    private func handle(_ request: TunnelRequest, reply: @escaping (TunnelResult) -> Void) throws {
        // 日志缓冲属于进程，不管内核在不在运行都能读（启动失败的日志也在里面）
        if case .logs(let since, let limit) = request.command {
            let page: LogPage = try rustJSON("读日志") { scepter_logs(since, UInt32(clamping: min(limit, Self.logPage)), &$0) }
            return reply(.logs(process: Self.process, page: page))
        }
        guard case .running(_, let instance, let run) = state else {
            throw TunnelFailure(.notRunning, "隧道没有在运行")
        }
        if request.command.mutates {
            // 有副作用的命令只对 App 看到的那一次运行执行
            guard request.run == run.id else { throw TunnelFailure(.staleRun, "隧道已经重新启动过，请重新操作") }
        }
        switch request.command {
        case .groups:
            reply(.groups(try snapshot(instance, run)))
        case .probe(let group, let member):
            guard !group.utf8.contains(0), member?.utf8.contains(0) != true else {
                throw TunnelFailure(.invalid, "分组或成员的名字里有 NUL")
            }
            let probe = ProbeReply { [weak self] ok in
                // 内核线程上只投递：回到队列上，确认还是这一次运行，取一份快照再回复
                guard let self else { return reply(.failure(TunnelFailure(.interrupted, "测速中断"))) }
                self.queue.async {
                    // 调度器停了、运行换了：中断。测完了但取不到快照：内核的错误（不当成中断）
                    guard ok, case .running(_, let instance, let current) = self.state, current.id == run.id else {
                        return reply(.failure(TunnelFailure(.interrupted, "测速中断")))
                    }
                    do {
                        reply(.groups(try self.snapshot(instance, current)))
                    } catch {
                        reply(.failure(error as? TunnelFailure ?? TunnelFailure(.kernel, error.localizedDescription)))
                    }
                }
            }
            let context = Unmanaged.passRetained(probe)
            var detail: UnsafeMutablePointer<CChar>?
            guard scepter_probe(instance, group, member, rustProbeDone, context.toOpaque(), &detail) == 0 else {
                // 没受理：回调不会被调用，自己释放
                context.release()
                throw TunnelFailure(.invalid, rustFailure("测速", detail).localizedDescription)
            }
            // 受理了：测完或者中断时由 rustProbeDone 回复
        case .select(let group, let member):
            // 传给 C 时 NUL 后面的部分会被截掉，可能切到别的成员。内核的 tag 里不会有 NUL
            guard !group.utf8.contains(0), !member.utf8.contains(0) else {
                throw TunnelFailure(.invalid, "分组或成员的名字里有 NUL")
            }
            var detail: UnsafeMutablePointer<CChar>?
            var unsaved: UnsafeMutablePointer<CChar>?
            guard scepter_select(instance, group, member, &unsaved, &detail) == 0 else {
                throw TunnelFailure(.invalid, rustFailure("切换分组", detail).localizedDescription)
            }
            replySwitched(instance, run, unsaved, reply)
        case .setMode(let mode):
            var detail: UnsafeMutablePointer<CChar>?
            var unsaved: UnsafeMutablePointer<CChar>?
            guard scepter_set_mode(instance, mode.rawValue, &unsaved, &detail) == 0 else {
                throw TunnelFailure(.invalid, rustFailure("切换出站模式", detail).localizedDescription)
            }
            replySwitched(instance, run, unsaved, reply)
        case .reload:
            guard !reloading else { throw TunnelFailure(.kernel, "正在换上新的配置，稍后再试") }
            let reload = ReloadReply { [weak self] result in
                guard let self else { return reply(.failure(TunnelFailure(.interrupted, "重载中断"))) }
                self.queue.async { self.reloaded(result, run: run, reply: reply) }
            }
            let context = Unmanaged.passRetained(reload)
            var detail: UnsafeMutablePointer<CChar>?
            guard scepter_reload(instance, rustReloadDone, context.toOpaque(), &detail) == 0 else {
                context.release()
                throw TunnelFailure(.kernel, rustFailure("重载配置", detail).localizedDescription)
            }
            reloading = true
            // 受理了：换好或者没换成时由 rustReloadDone 回复
        case .connections(let since, let limit, let active):
            let limit = UInt32(clamping: min(limit, Self.connectionPage))
            let page: ConnectionPage = try rustJSON("读连接") {
                scepter_connections(instance, since, limit, active, &$0)
            }
            reply(.connections(run: run, page: page))
        case .closeConnection(let id):
            let accepted = scepter_close_connection(instance, id)
            guard accepted >= 0 else { throw TunnelFailure(.kernel, "关闭连接失败") }
            reply(.closing(accepted: Int(accepted)))
        case .closeAllConnections:
            let accepted = scepter_close_all_connections(instance)
            guard accepted >= 0 else { throw TunnelFailure(.kernel, "关闭连接失败") }
            reply(.closing(accepted: Int(accepted)))
        case .traffic(let since):
            // 游标属于 App 以为的那次运行：对不上（扩展重启过）就当第一次读，给全量
            let since = request.run == run.id ? since : nil
            let page: TrafficPage = try rustJSON("读流量") { scepter_traffic(instance, since != nil, since ?? 0, &$0) }
            reply(.traffic(run: run, page: page))
        case .ruleSets:
            reply(.ruleSets(run: run, items: try ruleSets(instance)))
        case .updateRuleSets(let tag):
            // 现在受理的话可能落在新的配置上，App 看到的还是旧的
            guard !reloading else { throw TunnelFailure(.kernel, "正在换上新的配置，稍后再试") }
            guard tag?.utf8.contains(0) != true else { throw TunnelFailure(.invalid, "规则集的名字里有 NUL") }
            var detail: UnsafeMutablePointer<CChar>?
            guard scepter_update_rule_sets(instance, tag, &detail) == 0 else {
                throw TunnelFailure(.invalid, rustFailure("更新规则集", detail).localizedDescription)
            }
            reply(.ruleSets(run: run, items: try ruleSets(instance)))
        case .logs:
            break // 上面已经回复
        }
    }

    /// 重载有结果了。换上了就是新的一次运行（分组可能全变了）：连接和流量接着记，所以开始的时间不变。在队列上调。
    private func reloaded(_ result: Result<Data, TunnelFailure>, run: RunInfo, reply: (TunnelResult) -> Void) {
        guard case .running(let context, let instance, let current) = state, current.id == run.id else {
            return reply(.failure(TunnelFailure(.interrupted, "重载期间隧道停了")))
        }
        reloading = false
        do {
            let digest = try result.get()
            let next = RunInfo(id: UUID(), started: run.started, configDigest: digest)
            state = .running(context, instance, next)
            revision = 0
            log.write(SCEPTER_LOG_INFO, "已换上新的配置")
            watchWiFi(context.takeUnretainedValue(), instance: instance)
            reply(.groups(try snapshot(instance, next)))
        } catch {
            let failure = error as? TunnelFailure ?? TunnelFailure(.kernel, error.localizedDescription)
            reply(.failure(failure))
        }
    }

    /// 调一个返回 JSON 的内核函数（`call` 把错误写进参数），解成 `T`。失败抛 `TunnelFailure(.kernel)`。
    private func rustJSON<T: Decodable>(
        _ what: String, _ call: (inout UnsafeMutablePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    ) throws -> T {
        var detail: UnsafeMutablePointer<CChar>?
        guard let json = call(&detail) else {
            throw TunnelFailure(.kernel, rustFailure(what, detail).localizedDescription)
        }
        defer { scepter_string_free(json) }
        return try JSONDecoder().decode(T.self, from: Data(bytes: json, count: strlen(json)))
    }

    private func ruleSets(_ instance: OpaquePointer) throws -> [RuleSetState] {
        var detail: UnsafeMutablePointer<CChar>?
        guard let json = scepter_rule_sets(instance, &detail) else {
            throw TunnelFailure(.kernel, rustFailure("读规则集", detail).localizedDescription)
        }
        defer { scepter_string_free(json) }
        return try RuleSetState.decode(json)
    }

    /// 切换（分组或者出站模式）已经生效、内核保存过之后：回复保存的结果（`unsaved` 是没能保存的原因，这里释放）
    /// 和之后取的一份快照。已经生效，不再抛错：结果一定要回给 App。在队列上调。
    private func replySwitched(
        _ instance: OpaquePointer, _ run: RunInfo, _ unsaved: UnsafeMutablePointer<CChar>?,
        _ reply: (TunnelResult) -> Void
    ) {
        var saveError: String?
        if let unsaved {
            saveError = "本轮已切换，但没能保存：\(String(cString: unsaved))"
            scepter_string_free(unsaved)
        }
        // 切换、保存之后取一次采样；外层自动分组由内核异步重新算，可能还没跟上，App 之后会再读
        reply(.selected(snapshot: try? snapshot(instance, run), saveError: saveError))
    }

    /// 取一份全量分组快照和出站模式，编上这次运行里的下一个序号。在队列上调。
    private func snapshot(_ instance: OpaquePointer, _ run: RunInfo) throws -> GroupsSnapshot {
        let groups: [GroupState] = try rustJSON("读取分组") { scepter_groups(instance, &$0) }
        let mode: ModeState = try rustJSON("读取出站模式") { scepter_mode(instance, &$0) }
        revision += 1
        return GroupsSnapshot(run: run, revision: revision, groups: groups, mode: mode)
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            defer {
                self.log.flush()
                completionHandler()
            }
            if case .idle = self.state { return }
            self.log.write(SCEPTER_LOG_INFO, "停止隧道，NEProviderStopReason \(reason.rawValue)")
            if case .starting(let run, _) = self.state {
                self.failStart(run, error: scepterError("启动过程中收到停止请求"))
            } else {
                self.stopKernel()
            }
        }
    }
}
