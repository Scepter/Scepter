import NetworkExtension

private final class TunnelRun {
    weak var provider: PacketTunnelProvider?

    init(_ provider: PacketTunnelProvider) {
        self.provider = provider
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
    let reply: (TunnelResponse) -> Void

    init(_ reply: @escaping (TunnelResponse) -> Void) {
        self.reply = reply
    }
}

/// 内核测完一轮（ok 为 1）或者中断时调，正好一次。在内核的线程上：只把回复投递出去。
private let rustProbeDone: @convention(c) (UnsafeMutableRawPointer?, Int32) -> Void = { context, ok in
    guard let context else { return }
    let probe = Unmanaged<ProbeReply>.fromOpaque(context).takeRetainedValue()
    let response = ok == 1 ? TunnelResponse() : TunnelResponse(error: "测速中断")
    DispatchQueue.global().async { probe.reply(response) }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum State {
        case idle
        case starting(TunnelRun, (Error?) -> Void)
        case running(Unmanaged<TunnelRun>, OpaquePointer)
    }

    private let queue = DispatchQueue(label: "com.zayrick.spectra.tunnel.lifecycle", qos: .userInitiated)
    private let log = TunnelLog.shared
    private var state = State.idle
    /// 内核运行期间监控默认网络，换了时通知内核。
    private var network: DefaultNetworkMonitor?
    #if BENCH
    /// 性能测试的采样（见 Bench/StatsSampler.swift），只在有 perf.json 时有。
    private var sampler: StatsSampler?
    #endif

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async { [self] in
            guard case .idle = self.state else {
                let error = spectraError("隧道已在启动或运行中")
                self.log.write(SPECTRA_LOG_ERROR, error.localizedDescription)
                completionHandler(error)
                return
            }
            let run = TunnelRun(self)
            self.state = .starting(run, completionHandler)
            do {
                // 配置和分组选择在同一次持锁里取定，之后不再读盘（docs/design/groups.md 第 7 节）：
                // App 在这之前提交的选择这一轮就生效，之后提交的留给下一轮
                let inputs = try StartInputs.read()
                let config = try AppGroup.configText(inputs.config)
                #if BENCH
                self.log.install(filter: PerfSettings.load()?.log)
                #else
                self.log.install()
                #endif
                let settings = try TunnelSettings.parse(config).networkSettings()
                if let problem = inputs.selectionProblem { self.log.write(SPECTRA_LOG_WARN, problem) }
                let selections = SavedSelections.json(inputs.selections)
                self.setTunnelNetworkSettings(settings) { [weak self, weak run] error in
                    guard let self, let run else { return }
                    self.queue.async {
                        self.settingsApplied(to: run, config: config, selections: selections, error: error)
                    }
                }
                // 系统若一直没有回调，让这次启动也能以可诊断的错误结束。
                self.queue.asyncAfter(deadline: .now() + 30) { [weak self, weak run] in
                    guard let run else { return }
                    self?.failStart(run, error: spectraError("等待系统应用隧道网络设置超时（30 秒）"))
                }
            } catch {
                self.failStart(run, error: error)
            }
        }
    }

    private func settingsApplied(to run: TunnelRun, config: String, selections: String, error: Error?) {
        guard case .starting(let current, let completion) = state, current === run else { return }
        do {
            if let error { throw spectraError("应用隧道网络设置失败，\(error.localizedDescription)") }
            var detail: UnsafeMutablePointer<CChar>?
            let fd = spectra_find_utun(&detail)
            guard fd >= 0 else { throw rustFailure("查找 utun", detail) }

            let context = Unmanaged.passRetained(run)
            // NE 持有原 fd。Rust 用 F_DUPFD_CLOEXEC 复制，并在停止时关闭自己的副本。
            guard let instance = spectra_start(
                config, selections, fd, rustExit, context.toOpaque(), &detail
            ) else {
                context.release()
                throw rustFailure("启动内核", detail)
            }
            state = .running(context, instance)
            log.write(SPECTRA_LOG_INFO, "隧道已启动")
            network = DefaultNetworkMonitor(queue: queue) { [weak self, weak run] in
                // 上一轮的监控迟到的回调不能重置这一轮的内核
                guard let self, let run, case .running(let current, let instance) = self.state,
                      current.takeUnretainedValue() === run else { return }
                self.log.write(SPECTRA_LOG_INFO, "默认网络换了，关掉已有的连接")
                spectra_network_changed(instance)
            }
            #if BENCH
            if let perf = PerfSettings.load() {
                sampler = StatsSampler(settings: perf, queue: queue) { [weak self] in
                    guard let self, case .running(_, let instance) = self.state else { return nil }
                    var detail: UnsafeMutablePointer<CChar>?
                    guard let json = spectra_stats(instance, &detail) else {
                        spectra_string_free(detail)
                        return nil
                    }
                    defer { spectra_string_free(json) }
                    return String(cString: json)
                } failed: { [weak self] reason in
                    self?.log.write(SPECTRA_LOG_WARN, reason)
                }
                if sampler != nil {
                    log.write(SPECTRA_LOG_INFO, "性能采样已开启，每 \(perf.interval) 秒写一次 \(PerfSettings.output)")
                } else {
                    log.write(SPECTRA_LOG_WARN, "性能采样没开起来：打不开 \(PerfSettings.output)")
                }
            }
            #endif
            completion(nil)
        } catch {
            failStart(run, error: error)
        }
    }

    private func failStart(_ run: TunnelRun, error: Error) {
        guard case .starting(let current, let completion) = state, current === run else { return }
        state = .idle
        spectra_set_logger(nil, nil, nil)
        log.write(SPECTRA_LOG_ERROR, "启动失败，\(error.localizedDescription)")
        log.flush()
        completion(error as NSError)
    }

    private func stopKernel() {
        guard case .running(let context, let instance) = state else { return }
        state = .idle
        network?.cancel()
        network = nil
        #if BENCH
        sampler?.stop()
        sampler = nil
        #endif
        spectra_stop(instance)
        // spectra_stop 会等待 on_exit 返回，之后才能释放传给 Rust 的上下文。
        context.release()
        spectra_set_logger(nil, nil, nil)
    }

    fileprivate func kernelExited(_ run: TunnelRun, message: String) {
        // Rust 线程只投递消息。即使回调早于 spectra_start 返回，这里也会在句柄就位后执行。
        queue.async {
            guard case .running(let context, _) = self.state, context.takeUnretainedValue() === run else { return }
            self.log.write(SPECTRA_LOG_ERROR, "内核退出，\(message)")
            self.stopKernel()
            self.log.flush()
            self.cancelTunnelWithError(spectraError(message))
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        // 和启动、停止在同一个串行队列上：spectra_groups / spectra_select 不能和 spectra_stop 同时调用
        queue.async {
            let reply = { (response: TunnelResponse) -> Void in
                completionHandler?(try? JSONEncoder().encode(response))
            }
            do {
                let request = try JSONDecoder().decode(TunnelRequest.self, from: messageData)
                guard case .running(_, let instance) = self.state else { throw spectraError("隧道没有在运行") }
                try self.handle(request, instance: instance, reply: reply)
            } catch {
                reply(TunnelResponse(error: error.localizedDescription))
            }
        }
    }

    /// 处理一个请求，用 `reply` 回复（测速测完才回复）。出错时抛出，由调用方回复错误。
    private func handle(
        _ request: TunnelRequest, instance: OpaquePointer, reply: @escaping (TunnelResponse) -> Void
    ) throws {
        var response = TunnelResponse()
        switch request {
        case .groups:
            var detail: UnsafeMutablePointer<CChar>?
            guard let json = spectra_groups(instance, &detail) else { throw rustFailure("读取分组", detail) }
            defer { spectra_string_free(json) }
            let data = Data(bytes: json, count: strlen(json))
            response.groups = try JSONDecoder().decode([GroupState].self, from: data)
        case .probe(let group):
            guard !group.utf8.contains(0) else { throw spectraError("分组的名字里有 NUL") }
            let context = Unmanaged.passRetained(ProbeReply(reply))
            var detail: UnsafeMutablePointer<CChar>?
            guard spectra_probe(instance, group, rustProbeDone, context.toOpaque(), &detail) == 0 else {
                // 没受理：回调不会被调用，自己释放
                context.release()
                throw rustFailure("测速", detail)
            }
            // 受理了：测完或者中断时由 rustProbeDone 回复
            return
        case .select(let group, let member):
            // 传给 C 时 NUL 后面的部分会被截掉，可能切到别的成员。内核的 tag 里不会有 NUL
            guard !group.utf8.contains(0), !member.utf8.contains(0) else {
                throw spectraError("分组或成员的名字里有 NUL")
            }
            var detail: UnsafeMutablePointer<CChar>?
            guard spectra_select(instance, group, member, &detail) == 0 else {
                throw rustFailure("切换分组", detail)
            }
            response.selected = SavedSelection(group: group, member: member)
            // 持锁重读再改这一项：App 离线时可能改过别的分组
            do {
                try SavedSelections.commit(group: group, member: member)
            } catch {
                let message = "本轮已切换，但没能保存：\(error.localizedDescription)"
                log.write(SPECTRA_LOG_WARN, message)
                response.saveError = message
            }
        }
        reply(response)
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            defer {
                self.log.flush()
                completionHandler()
            }
            if case .idle = self.state { return }
            self.log.write(SPECTRA_LOG_INFO, "停止隧道，NEProviderStopReason \(reason.rawValue)")
            if case .starting(let run, _) = self.state {
                self.failStart(run, error: spectraError("启动过程中收到停止请求"))
            } else {
                self.stopKernel()
            }
        }
    }
}
