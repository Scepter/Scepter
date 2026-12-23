//! 含设备睡眠时间的单调时钟（`Instant` 在 Apple 上睡眠时停着）。

/// 单调时钟，毫秒，**含设备睡眠的时间**：流量图的横轴是真实经过的时间，
/// 解锁后睡前的流量不会被挤到"刚刚"；连接多久没动静也要算上睡着的时间。
/// Apple 上 `CLOCK_MONOTONIC` 睡眠时照样走（`CLOCK_UPTIME_RAW` 才停，`Instant` 用的是它），Linux 上是 `CLOCK_BOOTTIME`。
/// 取不到时是 None（调用方用上一次的，不换成别的时钟）。
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
pub fn continuous_ms() -> Option<u64> {
    #[cfg(target_vendor = "apple")]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts 是有效的可写指针
    if unsafe { libc::clock_gettime(CLOCK, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000)
}

/// 别的平台：不含睡眠的单调时钟，一直用它。
#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
pub fn continuous_ms() -> Option<u64> {
    use std::sync::OnceLock;
    use std::time::Instant;
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    Some(ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64)
}
