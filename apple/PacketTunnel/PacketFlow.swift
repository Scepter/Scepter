import Foundation
import NetworkExtension

/// 隧道的包流：NEPacketTunnelFlow 读到的包交给内核（scepter_tun_input），内核写出的包由它的回调直接写回
/// （writePackets）。约定见 ffi/include/scepter.h 的包流一节，设计见 docs/design/platform.md「托管模式」。
///
/// 输入只在这一轮自己的串行队列上：发起读、读完成、交给内核、留下没接受的尾部、处理恢复、停止，都在 `queue` 上，
/// 任何时刻最多一个 readPackets 在途。内核的恢复通知可能比 scepter_tun_input 的返回还早到，所以回调里只投递到
/// `queue`：真正处理时这里已经进了 paused，再核对 id。
///
/// 默认读用 readPackets。Bench 可以单独换读法，两种都用 writePackets 写回。
final class PacketPump {
    private enum State {
        /// 还没拿到数据面句柄。
        case idle
        /// 有一个 readPackets 在途。
        case reading
        /// 内核让暂停：等这个 id 的恢复通知。
        case paused(UInt64)
        /// 停了：不再读、不再交，迟到的读结果丢掉。
        case stopping
    }

    let flow: NEPacketTunnelFlow
    #if BENCH
    let perf = PerfSettings.load()
    #endif
    private let queue = DispatchQueue(label: "com.zayrick.scepter.tunnel.packets", qos: .userInitiated)
    // 以下只在 `queue` 上读写
    private var state = State.idle
    private var port: OpaquePointer?
    /// 读到了、内核还没接受的包，按顺序。桥接成 NSData：交给内核时用它的 bytes，整个调用期间保活。
    private var tail: [(data: NSData, family: Int32)] = []

    init(flow: NEPacketTunnelFlow) {
        self.flow = flow
    }

    /// 交给 scepter_start 的回调表。`context` 是保留着的这个对象，调用方在 scepter_stop 返回之后才放掉。
    func callbacks(context: UnsafeMutableRawPointer) -> scepter_tun_flow {
        scepter_tun_flow(write: rustWritePackets, resume: rustResume, ctx: context)
    }

    /// 内核启动好了，开始读。
    func start(port: OpaquePointer) {
        queue.async {
            guard case .idle = self.state else { return }
            self.port = port
            self.read()
        }
    }

    /// 停止读：在输入队列上同步走一次，返回后不会再调用 scepter_tun_input。在 scepter_stop 之前、别的队列上调用。
    /// 还没回来的 readPackets 不等，回来时发现已经停了就丢掉。
    func stop() {
        queue.sync {
            state = .stopping
            tail = []
        }
    }

    /// 内核排空了输入队列（在内核的线程上）：投递到输入队列，到了那里再核对。
    fileprivate func resumed(_ pauseID: UInt64) {
        queue.async {
            guard case .paused(let current) = self.state, current == pauseID else { return }
            if self.tail.isEmpty {
                self.read()
            } else {
                self.submit()
            }
        }
    }

    private func read() {
        state = .reading
        #if BENCH
        if perf?.readPacketObjects == true {
            flow.readPacketObjects { [weak self] packets in
                guard let self else { return }
                self.queue.async {
                    guard case .reading = self.state else { return }
                    self.tail = packets.map { ($0.data as NSData, Int32($0.protocolFamily)) }
                    self.submit()
                }
            }
            return
        }
        #endif
        flow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            self.queue.async { self.received(packets, protocols) }
        }
    }

    private func received(_ packets: [Data], _ protocols: [NSNumber]) {
        guard case .reading = state else { return }
        tail = zip(packets, protocols).map { ($0 as NSData, $1.int32Value) }
        submit()
    }

    /// 把尾部交给内核，按结果接着读、暂停或者停下。
    private func submit() {
        guard let port else { return }
        let result = withExtendedLifetime(tail) {
            let packets = tail.map { packet in
                scepter_packet(
                    data: packet.data.length > 0 ? packet.data.bytes.assumingMemoryBound(to: UInt8.self) : nil,
                    len: packet.data.length,
                    family: packet.family
                )
            }
            return packets.withUnsafeBufferPointer { scepter_tun_input(port, $0.baseAddress, $0.count) }
        }
        tail.removeFirst(min(result.accepted, tail.count))
        switch result.status {
        case SCEPTER_TUN_READY where tail.isEmpty:
            read()
        case SCEPTER_TUN_PAUSED:
            state = .paused(result.pause_id)
        case SCEPTER_TUN_CLOSED:
            state = .stopping
            tail = []
        default:
            // 参数不对，或者 READY 却没接受完：都是不该发生的，停下来比反复重交好查
            TunnelLog.shared.write(SCEPTER_LOG_ERROR, "内核没有接受交来的包（状态 \(result.status.rawValue)），不再读")
            state = .stopping
            tail = []
        }
    }
}

/// 内核运行期间的包流：泵、交给内核的回调上下文（保留到 scepter_stop 返回）、数据面句柄。只在生命周期队列上用。
struct PacketLink {
    let pump: PacketPump
    let context: Unmanaged<PacketPump>
    let port: OpaquePointer

    /// scepter_stop 之前：停止读，确认没有正在执行的 scepter_tun_input。
    func stop() {
        pump.stop()
    }

    /// scepter_stop 返回之后：内核不会再回调，释放数据面句柄和回调的上下文。
    func release() {
        scepter_tun_port_free(port)
        context.release()
    }
}

/// 内核写出的一批包：复制成 Data（Rust 的内存只在回调期间有效），整批一次 writePackets。在内核的工作线程上同步调用。
private let rustWritePackets: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<scepter_packet>?, Int) -> Bool = {
    context, packets, count in
    guard let context else { return false }
    guard count > 0 else { return true }
    guard let packets else { return false }
    let pump = Unmanaged<PacketPump>.fromOpaque(context).takeUnretainedValue()
    return autoreleasepool {
        var datas: [Data] = []
        var protocols: [NSNumber] = []
        datas.reserveCapacity(count)
        protocols.reserveCapacity(count)
        for packet in UnsafeBufferPointer(start: packets, count: count) {
            guard let bytes = packet.data else { continue }
            datas.append(Data(bytes: bytes, count: packet.len))
            protocols.append(NSNumber(value: packet.family))
        }
        return pump.flow.writePackets(datas, withProtocols: protocols)
    }
}

/// 内核让输入继续：只投递，见 PacketPump.resumed。
private let rustResume: @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void = { context, pauseID in
    guard let context else { return }
    Unmanaged<PacketPump>.fromOpaque(context).takeUnretainedValue().resumed(pauseID)
}
