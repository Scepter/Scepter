//! 资源上限（`limits`）：两套默认值、读取和检查。

use std::time::Duration;

use anyhow::bail;
use serde::Deserialize;
use tokio::sync::Semaphore;

use super::de::{present_duration, present_size};
use crate::dial;

/// 资源上限，整个内核共用（不分入站）。都可以不写：桌面上的默认值是 [`Default`]，
/// 内存受限的环境（iOS 的 Network Extension）是 [`constrained`](Self::constrained)，由宿主层选（[`Defaults`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsConfig {
    /// 最多同时有多少个 UDP NAT 映射（每个来源一个），满了丢掉新来源的包。
    /// 映射每经过一个出站就有一个通道（一个 socket，见 `udp_channels`）。
    pub udp_mappings: usize,
    /// 所有映射一共最多记多少个 UDP flow（一个来源发往一个目标是一个）。满了先清掉超时的 flow，
    /// 还是满就丢掉发往新目标的包，已有的 flow 不受影响。每个映射另有 1024 个的上限。
    /// 桌面上默认不限，只有每个映射的上限；内存受限的环境默认 2048（[`constrained`](Self::constrained)），
    /// 否则 flow 表可以长到映射数 × 1024。
    pub udp_flows: usize,
    /// UDP 映射多久没有客户端发出的包就结束，空闲这么久的 flow 也要重新路由；socks5 的 UDP 关联同样。
    /// 只有发出的包算：full-cone 下谁都能往映射的端口发包，回包也续命的话，
    /// 外面一直发包就能让映射一直占着名额。只收不发的应用因此会在超时后断开。
    /// RFC 4787 要求不少于 2 分钟（REQ-5），只要求发出的包续命（REQ-6），建议 5 分钟（REQ-5c）。
    pub udp_timeout: Duration,
    /// 排队中的 UDP 包（还没发出去的、还没交给入站的）最多占多少字节，超出就丢包。
    /// 各处的队列只限包数，包最大 64 KiB，靠这个保证最坏情况的内存。QUIC 嗅探重组 ClientHello 收下的数据也算在里面。
    pub udp_buffer: usize,
    /// DNS 缓存最多多少条。一条是（服务器, 域名, 记录类型）。
    pub dns_cache: usize,
    /// 最多同时有多少个发给上游、还在等应答的 DNS 查询（A、AAAA 各算一个），满了排队等。
    /// 每个查询一个 UDP socket（收包缓冲是线程共用的，不随查询数涨）。
    pub dns_inflight: usize,
    /// 所有入站最多同时处理多少条 TCP 连接（包括 socks5 UDP 关联的控制连接、TUN 接管的连接），
    /// 满了直接关闭新连接。
    pub tcp_connections: usize,
    /// 最多同时有多少个 UDP 通道（所有映射一起）。一个映射经过几个节点就有几个通道，
    /// 每个是一个 socket（socks 节点还有一条控制连接和一个发送缓冲）；收包缓冲是线程共用的。
    /// 一个映射加一个 direct 通道实测约 8 KB 堆。
    /// 满了新 flow 建不了通道，丢掉它的包，已有的不受影响。切换分组、load-balance 都会让一个映射用到更多节点。
    pub udp_channels: usize,
    /// 分组的健康检查最多同时进行几个（每个是一次经过节点的 HTTP 请求）。
    pub probes: usize,
    /// fake-ip 映射表最多多少条（一个域名一条，A 和 AAAA 共用），满了回收最久没用的。
    /// 还不超过地址池能发的地址数；比地址池小得多时，回收的旧地址要过很久才会重新发出（见 dns/fakeip.rs）。
    pub fake_ip: usize,
    /// real-ip 反查最多记多少个 IP，满了挤掉最早的。
    pub reverse_mapping: usize,
    /// 连接表里最近关闭的记录留多少条（docs/design/connections.md 第 4 节）。不能在配置里写：
    /// 桌面上留得多，连接换得快时读得慢的面板也不容易出缺口；内存受限的环境留得少。
    pub connection_history: usize,
    /// 每条多路复用的连接（hysteria2 的 QUIC、grpc 传输层的 HTTP/2）最多缓冲多少收到、应用还没读走的数据，QUIC 发送方向还没确认的数据同样多；
    /// 单个流是它的四分之一。也是吞吐的上限：窗口 / RTT。
    pub quic_window: usize,
    /// TCP 转发每个方向的缓冲最大多少。从 8 KiB 起步，一次读满了就翻倍到这个大小，空闲时缩回去（tunnel/relay.rs）：
    /// 越大每 GB 的系统调用越少、越省 CPU，只有正在大量传输的连接才用到这么大。
    /// WireGuard 用户态 TCP 每条连接的收发缓冲最大是它的 16 倍（outbound/wireguard/mod.rs 的 `tcp_buffer`）。
    pub relay_buffer: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            udp_mappings: 1024,
            udp_flows: tokio::sync::Semaphore::MAX_PERMITS,
            udp_timeout: Duration::from_secs(5 * 60),
            udp_buffer: 8 << 20,
            dns_cache: 4096,
            dns_inflight: 128,
            tcp_connections: 1024,
            udp_channels: 2048,
            probes: 4,
            fake_ip: 16384,
            reverse_mapping: 4096,
            // 一条几百字节
            connection_history: 4096,
            quic_window: 16 << 20,
            // 桌面按 2.5 Gbit/s 算（出口的常见上限）：每 100 微秒攒下约 31 KB，64 KiB 够用；再大只在回环上省 CPU，
            // 真实链路用不到，却抬高最坏情况的内存
            relay_buffer: 64 << 10,
        }
    }
}

impl LimitsConfig {
    /// 内存受限环境的默认值：iOS 的 Network Extension 进程约 50 MB 内存上限，闲置时整个扩展约 3 MiB。
    /// 单位成本和实测见 apple/bench/README.md。名额是上限，不用不占内存。
    pub fn constrained() -> Self {
        LimitsConfig {
            // 每个 UDP 来源一个，约 6 KiB。TUN 的 system-dns 查询不占映射
            udp_mappings: 512,
            // 不限的话 flow 表能长到映射数 × 1024
            udp_flows: 2048,
            udp_timeout: Duration::from_secs(2 * 60),
            udp_buffer: 1 << 20,
            dns_cache: 512,
            // 太小时一批新域名的连接要排队；在途查询不占收包缓冲，再大主要是上游的压力
            dns_inflight: 32,
            // 每条约 20 KiB（两个方向各 8 KiB 转发缓冲；大量传输时缓冲变大，见 relay_buffer）
            tcp_connections: 192,
            // 一个映射加一个 direct 通道约 8 KiB；socks 节点的通道还多一条控制连接
            udp_channels: 768,
            // 健康检查同时进行几个；内存和耗电都紧
            probes: 2,
            // 一条两三百字节；198.18.0.0/15 能放 31 轮，回收的旧地址很久后才会重发
            fake_ip: 4096,
            reverse_mapping: 1024,
            connection_history: 256,
            // 100ms RTT 下约 300 Mbit/s；连接很少（一个节点一条），这是最坏情况的内存
            quic_window: 4 << 20,
            // 手机的链路用不到更大的；192 条连接都在大量传输时最多约 6 MiB
            relay_buffer: 16 << 10,
        }
    }
}

/// 配置里写的 `limits`，没写的项是 `None`，由 [`resolve`](Self::resolve) 用默认值补齐。
/// 各项的含义见 [`LimitsConfig`]。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct LimitsInput {
    #[serde(default)]
    udp_mappings: Option<usize>,
    #[serde(default)]
    udp_flows: Option<usize>,
    #[serde(default, deserialize_with = "present_duration")]
    udp_timeout: Option<Duration>,
    #[serde(default, deserialize_with = "present_size")]
    udp_buffer: Option<usize>,
    #[serde(default)]
    dns_cache: Option<usize>,
    #[serde(default)]
    dns_inflight: Option<usize>,
    #[serde(default)]
    tcp_connections: Option<usize>,
    #[serde(default)]
    udp_channels: Option<usize>,
    #[serde(default)]
    probes: Option<usize>,
    #[serde(default)]
    fake_ip: Option<usize>,
    #[serde(default)]
    reverse_mapping: Option<usize>,
    #[serde(default, deserialize_with = "present_size")]
    quic_window: Option<usize>,
    #[serde(default, deserialize_with = "present_size")]
    relay_buffer: Option<usize>,
}

impl LimitsInput {
    /// 没写的项用 `defaults` 的。这里逐项列出（不用 `..`），以后加了一项而忘了接上时编译不过。
    pub(super) fn resolve(self, defaults: &LimitsConfig) -> LimitsConfig {
        LimitsConfig {
            udp_mappings: self.udp_mappings.unwrap_or(defaults.udp_mappings),
            udp_flows: self.udp_flows.unwrap_or(defaults.udp_flows),
            udp_timeout: self.udp_timeout.unwrap_or(defaults.udp_timeout),
            udp_buffer: self.udp_buffer.unwrap_or(defaults.udp_buffer),
            dns_cache: self.dns_cache.unwrap_or(defaults.dns_cache),
            dns_inflight: self.dns_inflight.unwrap_or(defaults.dns_inflight),
            tcp_connections: self.tcp_connections.unwrap_or(defaults.tcp_connections),
            udp_channels: self.udp_channels.unwrap_or(defaults.udp_channels),
            probes: self.probes.unwrap_or(defaults.probes),
            fake_ip: self.fake_ip.unwrap_or(defaults.fake_ip),
            reverse_mapping: self.reverse_mapping.unwrap_or(defaults.reverse_mapping),
            connection_history: defaults.connection_history,
            quic_window: self.quic_window.unwrap_or(defaults.quic_window),
            relay_buffer: self.relay_buffer.unwrap_or(defaults.relay_buffer),
        }
    }
}

impl LimitsConfig {
    /// 各项在合法范围内。
    pub(crate) fn check(&self) -> anyhow::Result<()> {
        // 逐项解构（不用 `..`）：以后加了一项，这里编译不过，要决定它怎么检查。
        // 结构、默认值和配置的读取（`LimitsInput`）也都逐项写全，加了一项而漏接哪一处都编译不过
        let LimitsConfig {
            udp_mappings,
            udp_flows,
            udp_timeout,
            udp_buffer,
            dns_cache,
            dns_inflight,
            tcp_connections,
            udp_channels,
            probes,
            fake_ip,
            reverse_mapping,
            // 不能在配置里写，两份默认值都不是 0
            connection_history: _,
            quic_window,
            relay_buffer,
        } = *self;
        let counts = [
            ("udp-mappings", udp_mappings),
            ("udp-flows", udp_flows),
            ("udp-buffer", udp_buffer),
            ("dns-cache", dns_cache),
            ("dns-inflight", dns_inflight),
            ("tcp-connections", tcp_connections),
            ("udp-channels", udp_channels),
            ("probes", probes),
            ("fake-ip", fake_ip),
            ("reverse-mapping", reverse_mapping),
        ];
        for (name, n) in counts {
            if n == 0 {
                bail!("limits.{name} 不能是 0");
            }
            // 这些值大多用作信号量的名额数，超过它的上限会 panic
            if n > Semaphore::MAX_PERMITS {
                bail!("limits.{name} 太大");
            }
        }
        // fake-ip 的代数数组一开始就按槽数分配（每个 8 字节），太大的话启动时（包括 App 的预检）就要占很多内存
        if fake_ip > 1 << 20 {
            bail!("limits.fake-ip 最多 1048576");
        }
        if udp_timeout < Duration::from_secs(2 * 60) {
            bail!("limits.udp-timeout 不能少于 2m（RFC 4787 REQ-5）");
        }
        // 计时器按"现在 + 超时"算，太大会溢出 panic；再长的空闲也没有意义
        if udp_timeout > Duration::from_secs(24 * 60 * 60) {
            bail!("limits.udp-timeout 不能超过 24h");
        }
        if udp_buffer < dial::MAX_PACKET {
            bail!("limits.udp-buffer 至少要 64KiB，否则大的 UDP 包永远排不进去");
        }
        // 单个流是它的四分之一，再小一个往返只能传几个包
        if quic_window < 256 << 10 {
            bail!("limits.quic-window 至少要 256KiB");
        }
        // 下限是起步的大小；上限防止写错单位（每条连接两个方向各一个）
        if !(8 << 10..=1 << 20).contains(&relay_buffer) {
            bail!("limits.relay-buffer 要在 8KiB 到 1MiB 之间");
        }
        Ok(())
    }
}
