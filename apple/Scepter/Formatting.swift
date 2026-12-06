import Foundation

/// 字节数，二进制单位（KB = 1024 字节）。0 就写 0，不拼成单词（系统默认会写成"Zero"）。
func bytes(_ count: UInt64) -> String {
    Int64(clamping: count).formatted(.byteCount(style: .binary, spellsOutZero: false))
}

/// 每秒字节数，比如 `1.3 MB/s`。
func rate(_ bytesPerSecond: Double) -> String {
    // 转回整数前先限住：大到 2^64 的 Double 转 UInt64 会崩
    bytes(UInt64(min(max(bytesPerSecond, 0), Double(Int64.max)).rounded())) + "/s"
}

/// `↑12 KB/s ↓1.3 MB/s`，下行没法算时是 `—`。
func speedText(_ speed: TrafficSpeed) -> String {
    "↑\(rate(speed.upload)) ↓\(speed.download.map(rate) ?? "—")"
}
