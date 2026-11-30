#if BENCH
import Foundation

/// 扩展进程自己的资源用量（内存、CPU、耗电），给性能测试用。读的是 Mach 的 task_info，结构用 SDK 自带的定义。
///
/// iOS 按 `phys_footprint` 判断 Network Extension 有没有超过内存上限（jetsam），所以内存看它，不看 RSS。
/// 读不到的项（系统调用失败、系统版本太旧没有这个字段）是 nil，写进 JSON 是 null，不当成 0。
struct ProcessMetrics {
    /// 现在的内存占用（jetsam 按它算），字节。
    var footprint: UInt64?
    /// 进程启动以来 `footprint` 的最大值，字节。
    var footprintPeak: UInt64?
    var resident: UInt64?
    /// 被系统压缩起来的内存，也算在 `footprint` 里。
    var compressed: UInt64?
    /// 离系统给这个进程的内存上限还剩多少字节（iOS 上就是离被 jetsam 杀掉还有多远）。没有上限时是 0。
    var limitRemaining: UInt64?
    /// malloc 分配出去、还在用的字节数（所有 zone，Rust 和 Swift 的都在里面）。
    var heapInUse: UInt64?
    /// malloc 向系统要来的字节数（含碎片）。
    var heapAllocated: UInt64?
    /// 累计 CPU 时间，微秒。
    var cpuUserUs: UInt64?
    var cpuSystemUs: UInt64?
    /// 累计耗电估计（系统按 CPU 时间、频率、核的类型算），纳焦。只有 arm64 上有。
    var energyNj: UInt64?
    /// 累计唤醒次数：中断唤醒，和把 CPU 从空闲状态叫醒的次数（后者最费电）。
    var interruptWakeups: UInt64?
    var idleWakeups: UInt64?
    var threads: UInt32?

    /// JSON 里的字段名和 apple/bench/analyze.py 读的一致。
    var json: [String: Any] {
        let fields: [(String, Any?)] = [
            ("footprint", footprint), ("footprint_peak", footprintPeak), ("resident", resident),
            ("compressed", compressed), ("limit_remaining", limitRemaining),
            ("heap_in_use", heapInUse), ("heap_allocated", heapAllocated),
            ("cpu_user_us", cpuUserUs), ("cpu_system_us", cpuSystemUs), ("energy_nj", energyNj),
            ("interrupt_wakeups", interruptWakeups), ("idle_wakeups", idleWakeups), ("threads", threads),
        ]
        return Dictionary(uniqueKeysWithValues: fields.map { ($0.0, $0.1 ?? NSNull()) })
    }

    static func sample() -> ProcessMetrics {
        var m = ProcessMetrics()
        readVm(&m)
        readPower(&m)
        // CPU 时间用 getrusage：task_power_info 的时间单位随机器变（Mach 时钟），这个是微秒
        var usage = rusage()
        if getrusage(RUSAGE_SELF, &usage) == 0 {
            let us = { (t: timeval) in UInt64(t.tv_sec) * 1_000_000 + UInt64(t.tv_usec) }
            m.cpuUserUs = us(usage.ru_utime)
            m.cpuSystemUs = us(usage.ru_stime)
        }
        // zone 为 nil 时统计所有 zone；没有返回值，读不到时是全 0
        var heap = malloc_statistics_t()
        malloc_zone_statistics(nil, &heap)
        if heap.size_allocated > 0 {
            m.heapInUse = UInt64(heap.size_in_use)
            m.heapAllocated = UInt64(heap.size_allocated)
        }
        m.threads = threadCount()
        return m
    }

    /// 系统填了 `T` 的前多少字节：系统比 SDK 旧时只填前面一部分。
    private struct Filled<T> {
        let bytes: Int

        /// 这个字段整个在填了的范围里。
        func has<V>(_ field: KeyPath<T, V>) -> Bool {
            guard let offset = MemoryLayout<T>.offset(of: field) else { return false }
            return offset + MemoryLayout<V>.size <= bytes
        }
    }

    /// 读一个 task_info 到 `info`，失败返回 nil。
    private static func taskInfo<T>(_ flavor: Int32, _ info: inout T) -> Filled<T>? {
        var count = mach_msg_type_number_t(MemoryLayout<T>.size / MemoryLayout<natural_t>.size)
        let ret = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(flavor), $0, &count)
            }
        }
        return ret == KERN_SUCCESS ? Filled(bytes: Int(count) * MemoryLayout<natural_t>.size) : nil
    }

    private static func readVm(_ m: inout ProcessMetrics) {
        var vm = task_vm_info_data_t()
        // 峰值从 rev3 起有，剩余上限从 rev4 起有
        guard let filled = taskInfo(TASK_VM_INFO, &vm) else { return }
        if filled.has(\.phys_footprint) { m.footprint = vm.phys_footprint }
        if filled.has(\.ledger_phys_footprint_peak) { m.footprintPeak = UInt64(max(vm.ledger_phys_footprint_peak, 0)) }
        if filled.has(\.resident_size) { m.resident = vm.resident_size }
        if filled.has(\.compressed) { m.compressed = vm.compressed }
        if filled.has(\.limit_bytes_remaining) { m.limitRemaining = vm.limit_bytes_remaining }
    }

    private static func readPower(_ m: inout ProcessMetrics) {
        var power = task_power_info_v2_data_t()
        // 旧系统只填到 TASK_POWER_INFO_V2_COUNT_OLD（没有末尾的 task_ptime、task_pset_switches）
        guard let filled = taskInfo(TASK_POWER_INFO_V2, &power) else { return }
        if filled.has(\.cpu_energy.task_interrupt_wakeups) { m.interruptWakeups = power.cpu_energy.task_interrupt_wakeups }
        if filled.has(\.cpu_energy.task_platform_idle_wakeups) { m.idleWakeups = power.cpu_energy.task_platform_idle_wakeups }
        #if arch(arm64)
        if filled.has(\.task_energy) { m.energyNj = power.task_energy }
        #endif
    }

    private static func threadCount() -> UInt32? {
        var list: thread_act_array_t?
        var count: mach_msg_type_number_t = 0
        guard task_threads(mach_task_self_, &list, &count) == KERN_SUCCESS, let list else { return nil }
        // 每个线程端口和数组本身都要还回去
        for i in 0..<Int(count) {
            mach_port_deallocate(mach_task_self_, list[i])
        }
        vm_deallocate(
            mach_task_self_, vm_address_t(UInt(bitPattern: list)),
            vm_size_t(Int(count) * MemoryLayout<thread_act_t>.stride))
        return count
    }
}
#endif
