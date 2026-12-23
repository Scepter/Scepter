import Foundation

/// 内核读出来的一次输入（scepter_load）：配置，和同一刻保存的分组选择、出站模式（docs/design/storage.md）。
/// App 用它预览、预选、更新规则集，扩展用它启动。不可变，可以在几个线程上同时用；最后一个引用放掉时释放。
final class KernelInputs: @unchecked Sendable {
    private var handle: OpaquePointer?
    /// 配置文件内容的摘要，和 `configDigest` 是同一种。
    let digest: Data

    /// 会阻塞（等共享锁、读文件、解析配置），不要在主线程调用。没有配置文件时返回 nil。
    /// 扩展不给 `gate`：最多等 10 秒的锁。
    static func load(gate: LockGate? = nil, cancel: OpaquePointer? = nil) throws -> KernelInputs? {
        let root = try AppGroup.directory().path
        let cache = try AppGroup.cacheDirectory().path
        var detail: UnsafeMutablePointer<CChar>?
        let handle = withLockGate(gate) { scepter_load(root, cache, $0, cancel, &detail) }
        guard let handle else {
            if detail == nil { return nil }
            throw rustFailure("读取配置", detail)
        }
        return KernelInputs(handle)
    }

    private init(_ handle: OpaquePointer) {
        self.handle = handle
        var digest = Data(count: 32)
        digest.withUnsafeMutableBytes { scepter_inputs_digest(handle, $0.bindMemory(to: UInt8.self).baseAddress) }
        self.digest = digest
    }

    deinit {
        scepter_inputs_free(handle)
    }

    /// 在 `body` 里借用句柄，期间不会释放。
    func withHandle<T>(_ body: (OpaquePointer?) throws -> T) rethrows -> T {
        try withExtendedLifetime(self) { try body(handle) }
    }

    /// 交给 scepter_prepare（它取走所有权），之后不能再用。只有扩展启动时用，那时没有别的引用。
    func take() -> OpaquePointer? {
        defer { handle = nil }
        return handle
    }
}

/// `LockGate` 是协议，C 那边要一个对象的地址。
private final class LockGateBox {
    let gate: LockGate

    init(_ gate: LockGate) {
        self.gate = gate
    }
}

/// 把 `LockGate` 做成 C 的许可，只在 `body` 里有效。
func withLockGate<T>(_ gate: LockGate?, _ body: (UnsafePointer<scepter_lock_gate>?) throws -> T) rethrows -> T {
    guard let gate else { return try body(nil) }
    let box = LockGateBox(gate)
    return try withExtendedLifetime(box) {
        var raw = scepter_lock_gate(
            ctx: Unmanaged.passUnretained(box).toOpaque(),
            enter: { Unmanaged<LockGateBox>.fromOpaque($0!).takeUnretainedValue().gate.enter() },
            leave: { Unmanaged<LockGateBox>.fromOpaque($0!).takeUnretainedValue().gate.leave() }
        )
        return try body(&raw)
    }
}
