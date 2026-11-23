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

            let context = Unmanaged.passRetained(run)
            // NE 持有原 fd。Rust 用 F_DUPFD_CLOEXEC 复制，并在停止时关闭自己的副本。
            guard let instance = spectra_start(config, fd, rustExit, context.toOpaque(), &detail) else {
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
