import Foundation

/// 字节数，二进制单位（KB = 1024 字节）。0 就写 0，不拼成单词（系统默认会写成"Zero"）。
func bytes(_ count: UInt64) -> String {
    Int64(clamping: count).formatted(.byteCount(style: .binary, spellsOutZero: false))
}

/// 每秒字节数，比如 `1.3 MB/s`。
func rate(_ bytesPerSecond: Double) -> String {
    bytes(UInt64(max(bytesPerSecond, 0).rounded())) + "/s"
}

/// `↑12 KB/s ↓1.3 MB/s`，下行没法算时是 `—`。
func speedText(_ speed: TrafficSpeed) -> String {
    "↑\(rate(speed.upload)) ↓\(speed.download.map(rate) ?? "—")"
}
