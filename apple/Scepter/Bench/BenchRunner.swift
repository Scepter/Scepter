#if BENCH
import Foundation
import Network
import UIKit

/// 性能测试（只在 Bench 构建配置里编译，见 apple/bench/README.md）：按共享目录里的 `bench.json` 依次产生流量
/// （这些流量经过隧道），每一步的开始、结束和结果追加到 `bench-events.jsonl`，和扩展写的 `stats.jsonl` 按时间对齐。
/// 压测服务器在 apple/bench/server.py。
struct BenchPlan: Decodable {
    static let file = "bench.json"
    static let output = "bench-events.jsonl"
    static let kinds: Set<String> = ["idle", "download", "upload", "hold", "udp", "dns", "reload"]

    /// 压测服务器的域名（经过 fake-ip 和内核的解析），比如 `192-168-1-2.sslip.io`。
    let server: String
    let tcpPort: UInt16
    let udpPort: UInt16
    let steps: [Step]

    struct Step: Decodable {
        /// 在一个计划里唯一：分析时按名字对齐开始和结束。
        let name: String
        /// idle、download、upload、hold、udp、dns。
        let kind: String
        var seconds: Double?
        var streams: Int?
        var bytes: Int?
        var count: Int?
        var pps: Double?
        var size: Int?
        var concurrency: Int?
        /// reload：轮流换上的配置，共享目录里的文件名。
        var configs: [String]?
        /// udp、hold、dns：每个连接用不同的子域名（不同的假 IP）。
        var distinct: Bool?
        /// 这一步结束后歇多久（让连接、映射回收），默认 5 秒。
        var rest: Double?
        /// 这一步最多跑多久，默认 180 秒。隧道中途断开时，有的连接永远等不到结果。
        var timeout: Double?
    }

    /// 没有 `bench.json` 时是 nil；有但写错了时抛错。
    static func load() throws -> BenchPlan? {
        let url = try AppGroup.file(file)
        guard let data = try? Data(contentsOf: url) else { return nil }
        let plan = try JSONDecoder().decode(Self.self, from: data)
        guard !plan.server.isEmpty, plan.tcpPort > 0, plan.udpPort > 0 else {
            throw scepterError("bench.json 要写 server、tcpPort、udpPort（端口不能是 0）")
        }
        guard !plan.steps.isEmpty else { throw scepterError("bench.json 没有步骤") }
        var names = Set<String>()
        for step in plan.steps {
            guard names.insert(step.name).inserted else { throw scepterError("bench.json 的步骤名 \(step.name) 重复了") }
            guard kinds.contains(step.kind) else { throw scepterError("bench.json 的步骤 \(step.name) 类型不认识：\(step.kind)") }
            let counts = [step.streams, step.bytes, step.count, step.size, step.concurrency].compactMap { $0 }
            let times = [step.seconds, step.pps, step.timeout].compactMap { $0 }
            guard counts.allSatisfy({ $0 > 0 }), times.allSatisfy({ $0 > 0 }), (step.rest ?? 0) >= 0 else {
                throw scepterError("bench.json 的步骤 \(step.name) 有不是正数的参数")
            }
        }
        return plan
    }
}

@MainActor
final class BenchRunner: ObservableObject {
    @Published private(set) var plan: BenchPlan?
    @Published private(set) var planError: String?
    @Published private(set) var running = false
    @Published private(set) var current = ""
    @Published private(set) var lastResult = ""
    /// 有步骤超时过：它的连接可能还在收发，会干扰之后的测试，重启 App 之前不再跑。
    @Published private(set) var poisoned = false

    /// reload 步骤用它。
    weak var vpn: TunnelController?

    private let queue = DispatchQueue(label: "com.zayrick.scepter.bench", attributes: .concurrent)

    /// 重新读 `bench.json`。
    func reload() {
        do {
            plan = try BenchPlan.load()
            planError = nil
        } catch {
            plan = nil
            planError = error.localizedDescription
        }
    }

    /// 整个 App 一个：标签页在各自的 UIHostingController 里，拿不到 SwiftUI 环境里的对象。
    static let shared = BenchRunner()

    /// `-autobench` 每个进程只跑一次（每个窗口都会叫 autorun）。
    private var autoran = false

    /// 带 `-autobench` 启动时（devicectl 推送计划后启动 App）：连上隧道，跑完计划，再断开，
    /// 所以每一轮都是新的扩展进程（以采样里的 pid 为准）。再带 `-novpn` 时不连隧道，测同一网络不经过隧道的基线。
    func autorun(vpn: TunnelController) async {
        let arguments = ProcessInfo.processInfo.arguments
        guard arguments.contains("-autobench"), !autoran else { return }
        autoran = true
        reload()
        guard let plan else { return }
        self.vpn = vpn
        let tunnel = !arguments.contains("-novpn")
        let idle = { vpn.status == .disconnected || vpn.status == .invalid }
        // 上一轮没断开（比如 App 被中途结束）时先断开：每一轮都要是新的扩展进程、用这一轮推送的配置
        let stopped = !idle()
        if stopped {
            vpn.stop()
            guard await Self.wait(seconds: 20, until: idle) else { return }
        }
        guard tunnel else {
            // 开始前再看一眼：隧道又连上了的话，测到的就不是"不经过隧道"了
            guard idle() else { return }
            await run(plan, tunnel: false)
            return
        }
        if stopped {
            // 给旧的扩展进程留点时间退出；这期间又连上了的话不是这一轮启动的，不跑
            guard (try? await Task.sleep(for: .seconds(2))) != nil, idle() else { return }
        }
        // 只有这一轮自己连上的才在结束时断开：已经在运行（别处启动的）、没连上时不碰；
        // 跑的期间被停掉又被别人连上了，那是别人的连接，也不碰
        guard await vpn.start() == .connected else { return }
        let epoch = vpn.connectionEpoch
        defer { if vpn.connectionEpoch == epoch { vpn.stop() } }
        await run(plan)
    }

    /// 等到 `done` 成立；超时或者任务被取消时返回 false。
    private static func wait(seconds: Double, until done: () -> Bool) async -> Bool {
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(seconds)
        while !done() {
            guard clock.now < deadline, (try? await Task.sleep(for: .milliseconds(500))) != nil else { return false }
        }
        return true
    }

    /// `tunnel` 记进事件文件：不经过隧道的基线没有扩展的采样，分析时只看 App 测到的结果。
    func run(_ plan: BenchPlan, tunnel: Bool = true) async {
        guard !running, !poisoned else { return }
        running = true
        // 压测期间不让屏幕锁上：锁屏后 App 被挂起，流量就停了
        UIApplication.shared.isIdleTimerDisabled = true
        defer {
            running = false
            current = ""
            UIApplication.shared.isIdleTimerDisabled = false
        }
        record(["event": "plan", "steps": plan.steps.count, "tunnel": tunnel])
        for step in plan.steps {
            current = step.name
            record(["event": "start", "step": step.name, "kind": step.kind])
            let started = Date()
            var result: [String: Any]
            var timedOut = false
            do {
                result = try await withTimeout(step.timeout ?? 180) { try await self.perform(step, plan: plan) }
            } catch let error as BenchTimeout {
                result = ["error": error.localizedDescription]
                timedOut = true
            } catch {
                result = ["error": error.localizedDescription]
            }
            result["event"] = "end"
            result["step"] = step.name
            result["elapsed"] = Date().timeIntervalSince(started)
            if timedOut { result["timeout"] = true }
            record(result)
            lastResult = "\(step.name): \(result)"
            // 超时的步骤可能还有连接没停下（NWConnection 的回调不响应取消），后面的步骤都会被它干扰：整轮作废
            if timedOut {
                poisoned = true
                record(["event": "aborted", "step": step.name])
                break
            }
            try? await Task.sleep(for: .seconds(step.rest ?? 5))
        }
        record(["event": "done"])
    }

    private func record(_ fields: [String: Any]) {
        var fields = fields
        fields["t"] = Int64(Date().timeIntervalSince1970 * 1000)
        guard let data = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]),
              let url = try? AppGroup.file(BenchPlan.output) else { return }
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil)
        }
        guard let file = try? FileHandle(forWritingTo: url) else { return }
        defer { try? file.close() }
        _ = try? file.seekToEnd()
        try? file.write(contentsOf: data + Data("\n".utf8))
    }

    nonisolated private static func host(_ plan: BenchPlan, _ i: Int, distinct: Bool) -> NWEndpoint.Host {
        NWEndpoint.Host(distinct ? "b\(i).\(plan.server)" : plan.server)
    }

    /// 换 `count` 次配置（每次隔 `seconds` 秒），同时一直有 `streams` 条下载。每次之前开一条连接，换完看：
    /// 它还通不通（应该通），上一次之前开的断了没有（应该断了），新的连接要多久。每次的结果各记一行。
    private func reloads(_ step: BenchPlan.Step, plan: BenchPlan, tcp: NWEndpoint.Port) async throws -> [String: Any] {
        guard let vpn, let configs = step.configs, !configs.isEmpty else { throw scepterError("reload 要写 configs") }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(plan.server), port: tcp)
        let queue = queue
        let echo = { @Sendable (c: Conn) async -> Bool in
            guard (try? await c.send(Data("ping\n".utf8))) != nil else { return false }
            return (try? await c.readLine(timeout: 3)) == "ping"
        }
        let open = { @Sendable () async throws -> Conn in
            let c = try await Conn.open(endpoint, .tcp, queue)
            try await c.send(Data("E\n".utf8))
            return c
        }
        let done = Counter(), cut = Counter()
        let bytes = step.bytes ?? 20_000_000
        let load = Task.detached {
            await withTaskGroup(of: Void.self) { group in
                for _ in 0..<(step.streams ?? 0) {
                    group.addTask {
                        while !Task.isCancelled {
                            guard let c = try? await Conn.open(endpoint, .tcp, queue) else { cut.add(1); continue }
                            defer { c.cancel() }
                            guard (try? await c.send(Data("D \(bytes)\n".utf8))) != nil,
                                  (try? await c.readAll()) == bytes else { cut.add(1); continue }
                            done.add(1)
                        }
                    }
                }
            }
        }
        defer { load.cancel() }
        var older: Conn?
        var failures = 0, kept = 0, closed = 0
        var times: [Double] = []
        let count = step.count ?? 10
        for i in 0..<count {
            try Task.checkCancellation()
            let conn = try await open()
            guard await echo(conn) else { throw scepterError("回显不通") }
            try await Self.install(configs[i % configs.count])
            vpn.configurationsChanged()
            let start = Date()
            vpn.applyConfig()
            while vpn.applying {
                guard Date().timeIntervalSince(start) < 90 else { throw scepterError("重载没有结束") }
                try await Task.sleep(for: .milliseconds(2))
            }
            let ms = Date().timeIntervalSince(start) * 1000
            let error = vpn.applyError
            let alive = await echo(conn)
            var fresh: Double?
            let began = Date()
            if let c = try? await open(), await echo(c) { fresh = Date().timeIntervalSince(began) * 1000; c.cancel() }
            var gone: Bool?
            if let older { gone = await !echo(older); older.cancel() }
            if error == nil { times.append(ms) } else { failures += 1 }
            if alive { kept += 1 }
            if gone == true { closed += 1 }
            record(["event": "reload", "step": step.name, "n": i, "ms": ms, "error": error ?? NSNull(), "alive": alive,
                    "older_closed": gone ?? NSNull(), "fresh_ms": fresh ?? NSNull()])
            older = conn
            try await Task.sleep(for: .seconds(step.seconds ?? 3))
        }
        older?.cancel()
        times.sort()
        return ["count": count, "failed": failures, "kept": kept, "older_closed": closed,
                "median_ms": times.isEmpty ? 0 : times[times.count / 2], "max_ms": times.last ?? 0,
                "downloads": done.value, "downloads_cut": cut.value]
    }

    /// 用共享目录里的 `name` 换掉现在选中的配置的内容。
    private static func install(_ name: String) async throws {
        try await withBackgroundTime { gate in
            let data = try Data(contentsOf: AppGroup.file(name))
            try SharedLock.run(gate: gate) {
                try data.write(to: ConfigurationLibrary.currentFile(), options: .atomic)
            }
        }.get()
    }

    private func perform(_ step: BenchPlan.Step, plan: BenchPlan) async throws -> [String: Any] {
        guard let tcp = NWEndpoint.Port(rawValue: plan.tcpPort), let udp = NWEndpoint.Port(rawValue: plan.udpPort) else {
            throw scepterError("bench.json 的端口不对")
        }
        switch step.kind {
        case "idle":
            try await Task.sleep(for: .seconds(step.seconds ?? 30))
            return [:]

        case "download", "upload":
            let streams = step.streams ?? 1
            let bytes = step.bytes ?? 100_000_000
            let upload = step.kind == "upload"
            let start = Date()
            let moved = try await withThrowingTaskGroup(of: Int.self) { group in
                for _ in 0..<streams {
                    group.addTask { [queue] in
                        let c = try await Conn.open(.hostPort(host: NWEndpoint.Host(plan.server), port: tcp), .tcp, queue)
                        defer { c.cancel() }
                        if upload {
                            try await c.send(Data("U\n".utf8))
                            let chunk = Data(count: 256 * 1024)
                            var left = bytes
                            while left > 0 {
                                try Task.checkCancellation()
                                let n = min(left, chunk.count)
                                try await c.send(chunk.prefix(n))
                                left -= n
                            }
                            try await c.finish()
                            // 服务器回复它收到了多少字节
                            let reply = try await c.readLine(timeout: 30)
                            guard Int(reply) == bytes else {
                                throw scepterError("服务器只收到 \(reply) 字节，应该是 \(bytes)")
                            }
                            return bytes
                        } else {
                            try await c.send(Data("D \(bytes)\n".utf8))
                            let received = try await c.readAll()
                            guard received == bytes else {
                                throw scepterError("只收到 \(received) 字节，应该是 \(bytes)")
                            }
                            return received
                        }
                    }
                }
                return try await group.reduce(0, +)
            }
            let seconds = Date().timeIntervalSince(start)
            return ["bytes": moved, "seconds": seconds, "mbps": Double(moved) * 8 / seconds / 1e6]

        case "hold":
            // 同时开着 count 条连接，每条收到服务器的 ok 才算通（TUN 下本地握手总会成功）
            let count = step.count ?? 100
            let distinct = step.distinct ?? false
            var conns: [Conn] = []
            var ok = 0, failed = 0
            let start = Date()
            await withTaskGroup(of: Conn?.self) { group in
                for i in 0..<count {
                    group.addTask { [queue] in
                        let endpoint = NWEndpoint.hostPort(host: Self.host(plan, i, distinct: distinct), port: tcp)
                        guard let c = try? await Conn.open(endpoint, .tcp, queue) else { return nil }
                        do {
                            try await c.send(Data("H\n".utf8))
                            guard try await c.readLine(timeout: 15) == "ok" else { c.cancel(); return nil }
                            return c
                        } catch {
                            c.cancel()
                            return nil
                        }
                    }
                }
                for await c in group {
                    if let c { conns.append(c); ok += 1 } else { failed += 1 }
                }
            }
            let setup = Date().timeIntervalSince(start)
            try? await Task.sleep(for: .seconds(step.seconds ?? 20))
            conns.forEach { $0.cancel() }
            return ["ok": ok, "failed": failed, "setup_seconds": setup]

        case "udp":
            // count 个 UDP socket（各自一个源端口，也就是一个映射），每个每秒发 pps 个包，统计回显
            let count = step.count ?? 100
            let pps = step.pps ?? 1
            let size = step.size ?? 100
            let seconds = step.seconds ?? 20
            let distinct = step.distinct ?? false
            let payload = Data(count: size)
            let start = Date()
            let totals = await withTaskGroup(of: (Int, Int, Bool).self) { group in
                for i in 0..<count {
                    group.addTask { [queue] in
                        let endpoint = NWEndpoint.hostPort(host: Self.host(plan, i, distinct: distinct), port: udp)
                        guard let c = try? await Conn.open(endpoint, .udp, queue) else { return (0, 0, false) }
                        defer { c.cancel() }
                        let received = c.countDatagrams()
                        var sent = 0
                        let interval = 1 / pps
                        var next = Date()
                        while Date().timeIntervalSince(start) < seconds, !Task.isCancelled {
                            c.sendDatagram(payload)
                            sent += 1
                            next += interval
                            let wait = next.timeIntervalSinceNow
                            if wait > 0 { try? await Task.sleep(for: .seconds(wait)) }
                        }
                        try? await Task.sleep(for: .seconds(1))
                        return (sent, received.value, true)
                    }
                }
                var sent = 0, received = 0, opened = 0
                for await (s, r, ok) in group {
                    sent += s
                    received += r
                    if ok { opened += 1 }
                }
                return (sent, received, opened)
            }
            let elapsed = Date().timeIntervalSince(start)
            // 建不起来的 socket 不发包，只看 loss 会漏掉它们
            return ["sockets": count, "opened": totals.2, "sent": totals.0, "received": totals.1,
                    "loss": totals.0 == 0 ? 1 : 1 - Double(totals.1) / Double(totals.0),
                    "pps": Double(totals.1) / elapsed]

        case "dns":
            // 查 count 个不同的域名（每个一个假 IP），同时最多 concurrency 个
            let count = step.count ?? 1000
            let concurrency = step.concurrency ?? 16
            let start = Date()
            var failed = 0
            var latencies: [Double] = []
            await withTaskGroup(of: Double?.self) { group in
                var next = 0
                func add() {
                    let name = "d\(next).\(Int(start.timeIntervalSince1970)).\(plan.server)"
                    next += 1
                    group.addTask { await Resolver.lookup(name) }
                }
                for _ in 0..<min(concurrency, count) { add() }
                for await latency in group {
                    if let latency { latencies.append(latency) } else { failed += 1 }
                    if next < count, !Task.isCancelled { add() }
                }
            }
            latencies.sort()
            let p = { (q: Double) in latencies.isEmpty ? 0 : latencies[min(latencies.count - 1, Int(Double(latencies.count) * q))] }
            let elapsed = Date().timeIntervalSince(start)
            return ["ok": latencies.count, "failed": failed, "qps": Double(count) / elapsed,
                    "p50_ms": p(0.5) * 1000, "p99_ms": p(0.99) * 1000]

        case "reload":
            return try await reloads(step, plan: plan, tcp: tcp)

        default:
            throw scepterError("不认识的步骤类型 \(step.kind)")
        }
    }
}

private struct BenchTimeout: LocalizedError {
    let seconds: Double
    var errorDescription: String? { "超时（\(Int(seconds)) 秒）" }
}

/// 超时就抛错返回，不等 `operation` 结束：NWConnection 的回调不响应取消，等它可能永远等不到。
/// 超时后 `operation` 被取消、留在后台，压测里可以接受。
@MainActor
private func withTimeout<T: Sendable>(_ seconds: Double, _ operation: @escaping @MainActor () async throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        let once = Once()
        let work = Task { @MainActor in
            do {
                let value = try await operation()
                if once.take() { continuation.resume(returning: value) }
            } catch {
                if once.take() { continuation.resume(throwing: error) }
            }
        }
        Task {
            try? await Task.sleep(for: .seconds(seconds))
            if once.take() {
                work.cancel()
                continuation.resume(throwing: BenchTimeout(seconds: seconds))
            }
        }
    }
}

/// getaddrinfo 只要 IPv4（fake-ip 只有 IPv4 池），返回耗时；失败返回 nil。
private enum Resolver {
    static func lookup(_ name: String) async -> Double? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global().async {
                var hints = addrinfo()
                hints.ai_family = AF_INET
                hints.ai_socktype = SOCK_STREAM
                var result: UnsafeMutablePointer<addrinfo>?
                let start = Date()
                let code = getaddrinfo(name, nil, &hints, &result)
                let elapsed = Date().timeIntervalSince(start)
                if let result { freeaddrinfo(result) }
                continuation.resume(returning: code == 0 ? elapsed : nil)
            }
        }
    }
}

/// 线程安全的计数。
private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    func add(_ k: Int) { lock.lock(); n += k; lock.unlock() }
    var value: Int { lock.lock(); defer { lock.unlock() }; return n }
}

/// NWConnection 的 async 包装，只有压测要用的几个操作。
private final class Conn: @unchecked Sendable {
    let connection: NWConnection

    private init(_ connection: NWConnection) {
        self.connection = connection
    }

    static func open(_ endpoint: NWEndpoint, _ parameters: NWParameters, _ queue: DispatchQueue, timeout: Double = 15) async throws -> Conn {
        let connection = NWConnection(to: endpoint, using: parameters)
        let conn = Conn(connection)
        let once = Once()
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if once.take() { continuation.resume() }
                case .failed(let error), .waiting(let error):
                    if once.take() { connection.cancel(); continuation.resume(throwing: error) }
                case .cancelled:
                    if once.take() { continuation.resume(throwing: scepterError("连接被取消")) }
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                if once.take() { connection.cancel(); continuation.resume(throwing: scepterError("连接超时")) }
            }
        }
        return conn
    }

    func cancel() { connection.cancel() }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            })
        }
    }

    /// 关闭写方向（TCP FIN）。
    func finish() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            })
        }
    }

    func read(max: Int, timeout: Double) async throws -> Data {
        let once = Once()
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            connection.receive(minimumIncompleteLength: 1, maximumLength: max) { data, _, _, error in
                guard once.take() else { return }
                if let error { continuation.resume(throwing: error) } else { continuation.resume(returning: data ?? Data()) }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                if once.take() { continuation.resume(throwing: scepterError("读超时")) }
            }
        }
    }

    /// 读服务器的一行回复（`ok` 或者字节数，到换行为止，不含换行）。TCP 可能分几次交付。
    func readLine(timeout: Double) async throws -> String {
        var line = Data()
        let deadline = Date() + timeout
        while !line.contains(0x0A) {
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else { throw scepterError("读超时") }
            let chunk = try await read(max: 64, timeout: left)
            guard !chunk.isEmpty else { throw scepterError("服务器的回复没有换行就关闭了") }
            line.append(chunk)
            guard line.count <= 64 else { throw scepterError("服务器的回复太长") }
        }
        return String(decoding: line.prefix { $0 != 0x0A }, as: UTF8.self)
    }

    /// 一直读到对方关闭，返回字节数。
    func readAll() async throws -> Int {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Int, Error>) in
            var total = 0
            func next() {
                connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { data, _, complete, error in
                    total += data?.count ?? 0
                    if let error { continuation.resume(throwing: error) }
                    else if complete { continuation.resume(returning: total) }
                    else { next() }
                }
            }
            next()
        }
    }

    func sendDatagram(_ data: Data) {
        connection.send(content: data, completion: .idempotent)
    }

    /// 一直收数据报，返回计数器。
    func countDatagrams() -> Counter {
        let counter = Counter()
        func next() {
            connection.receiveMessage { [weak connection] data, _, _, error in
                if data != nil { counter.add(1) }
                if error == nil, connection?.state == .ready { next() }
            }
        }
        next()
        return counter
    }
}

/// 只让第一个调用者拿到 true。
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func take() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}
#endif
