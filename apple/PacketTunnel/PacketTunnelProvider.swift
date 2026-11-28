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

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum State {
        case idle
        case starting(TunnelRun, (Error?) -> Void)
        case running(Unmanaged<TunnelRun>, OpaquePointer)
    }

    private let queue = DispatchQueue(label: "com.zayrick.spectra.tunnel.lifecycle", qos: .userInitiated)
    private let log = TunnelLog.shared
    private var state = State.idle
    /// 用户切换过的分组选择，启动时从文件读出，切换成功后更新并写回。
    private var selections: [SavedSelection] = []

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
                let url = try AppGroup.file(AppGroup.configFile)
                let config = try AppGroup.configText(Data(contentsOf: url))
                self.log.install()
                let settings = try TunnelSettings.parse(config).networkSettings()
                self.setTunnelNetworkSettings(settings) { [weak self, weak run] error in
                    guard let self, let run else { return }
                    self.queue.async {
                        self.settingsApplied(to: run, config: config, error: error)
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

    private func settingsApplied(to run: TunnelRun, config: String, error: Error?) {
        guard case .starting(let current, let completion) = state, current === run else { return }
        do {
            if let error { throw spectraError("应用隧道网络设置失败，\(error.localizedDescription)") }
            var detail: UnsafeMutablePointer<CChar>?
            let fd = spectra_find_utun(&detail)
            guard fd >= 0 else { throw rustFailure("查找 utun", detail) }

            let saved = SavedSelections.load()
            if let problem = saved.problem { log.write(SPECTRA_LOG_WARN, problem) }
            selections = saved.selections

            let context = Unmanaged.passRetained(run)
            // NE 持有原 fd。Rust 用 F_DUPFD_CLOEXEC 复制，并在停止时关闭自己的副本。
            guard let instance = spectra_start(
                config, SavedSelections.json(selections), fd, rustExit, context.toOpaque(), &detail
            ) else {
                context.release()
                throw rustFailure("启动内核", detail)
            }
            state = .running(context, instance)
            log.write(SPECTRA_LOG_INFO, "隧道已启动")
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
            let response: TunnelResponse
            do {
                let request = try JSONDecoder().decode(TunnelRequest.self, from: messageData)
                guard case .running(_, let instance) = self.state else { throw spectraError("隧道没有在运行") }
                response = try self.handle(request, instance: instance)
            } catch {
                response = TunnelResponse(error: error.localizedDescription)
            }
            completionHandler?(try? JSONEncoder().encode(response))
        }
    }

    private func handle(_ request: TunnelRequest, instance: OpaquePointer) throws -> TunnelResponse {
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
            var detail: UnsafeMutablePointer<CChar>?
            guard spectra_probe(instance, group, &detail) == 0 else { throw rustFailure("测速", detail) }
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
            SavedSelections.set(&selections, group: group, member: member)
            do {
                try SavedSelections.save(selections)
            } catch {
                let message = "已切换，但没能保存，重启后会恢复成原来的：\(error.localizedDescription)"
                log.write(SPECTRA_LOG_WARN, message)
                response.saveError = message
            }
        }
        return response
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
