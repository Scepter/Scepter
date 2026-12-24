//! 给宿主看的统计：[`Control`](crate::Control) 交出去，数据面各处填。

/// 首页流量图的一次读数，见 [`Control::traffic`](crate::Control::traffic)。
///
/// 时间是这次运行开始后的秒号（含设备睡眠的单调时钟），第 `n` 秒是 `[n, n+1)` 秒里计的字节，口径同 [`Stats`] 的总量。
#[derive(Debug, Clone, serde::Serialize)]
pub struct TrafficPage {
    /// 覆盖的秒是 `[from, to)`，都已经结束、不会再变。`to` 是读的时候正在记的这一秒，下一次把它当 `since` 传回来。
    /// `from` 等于传的 `since` 时是接着上一次的增量，不等于时是时间窗（最近 120 秒）的全量，宿主整个替换，
    /// `from` 之前的不知道，不能当成 0。
    pub from: u64,
    pub to: u64,
    /// 范围里有流量的秒，`[秒号, 上行字节, 下行字节]`，从小到大。范围里没列出来的秒是 0。
    pub buckets: Vec<[u64; 3]>,
    /// 读的时候这次运行开始了多少毫秒，和 `to` 是同一次取的时间（`sampled_ms / 1000 == to`）。宿主拿它把内核的秒
    /// 换算到自己的时钟上（对准下一个整秒去读、让图平滑地滚动）。这次没取到时间时不出现。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sampled_ms: Option<u64>,
    /// 这次运行一共的上行、下行字节，同 [`Stats`]，可以包含正在记的这一秒。
    pub upload: u64,
    pub download: u64,
    /// 现在的 TCP 连接数加 UDP flow 数。
    pub connections: usize,
}

/// 运行中各项资源用了多少（对照 `limits` 里的上限），和一共传了多少字节。
/// 流量、拒绝和 UDP 分环节计数从启动起累计。各项分别读取，不是同一瞬间的快照。
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct Stats {
    /// 这次运行一共的上行、下行字节（累计值），按客户端这一侧算，包括已经关闭的连接和不属于哪条连接的流量
    /// （共用通道的 UDP 回包、TUN 的 system-dns），见 docs/design/connections.md 第 3 节。
    /// 宿主隔一段时间读一次，两次相减就是速度。
    pub upload: u64,
    pub download: u64,
    /// 读的时候这次运行开始多久了（单调时钟，毫秒）。算速度用它的差，不用宿主收到的时间。
    pub uptime_ms: u64,
    /// 内核登记过、还没结束的任务（连接、UDP 映射和它的子任务、DNS 查询……）。
    pub tasks: usize,
    pub tcp_connections: usize,
    pub udp_mappings: usize,
    pub udp_flows: usize,
    pub udp_channels: usize,
    /// 排队中的 UDP 包占的字节数。
    pub udp_buffer: usize,
    /// 发给上游、还在等应答的 DNS 查询。
    pub dns_inflight: usize,
    /// DNS 缓存的条数。
    pub dns_cache: usize,
    /// fake-ip 用上的槽数。
    pub fake_ip: usize,
    /// real-ip 反查记着的 IP 数。
    pub reverse_mapping: usize,
    /// 下面是启动以来名额满了被拒绝的累计次数（见 tunnel/rejects.rs）：
    /// 新来源的 UDP 包（每包一次）。
    pub udp_mapping_rejects: u64,
    /// 发往新目标的 UDP 包（每包一次）。
    pub udp_flow_rejects: u64,
    /// 建 UDP 通道的请求。
    pub udp_channel_rejects: u64,
    /// 新 TCP 连接。
    pub tcp_connection_rejects: u64,
    /// 系统 DNS 查询（同时在回答的太多）。
    pub system_dns_rejects: u64,
    /// UDP 包（缓冲预算不够，两个方向都算，含 DNS 查询和应答）。
    pub udp_buffer_rejects: u64,
    /// 发回客户端的 UDP 包（回包队列满）。
    pub udp_reply_queue_rejects: u64,
    /// `method: drop` 的拒绝动作的 TCP 连接（同时在等的太多，改成立即拒绝）。
    pub tcp_drop_wait_rejects: u64,
    /// 被路由规则拒绝的次数（累计）：TCP 按连接，UDP 按判决（记着的目标再来的包不算），
    /// docs/design/reject.md 第 7 节。和上面这些名额满了的拒绝不是一回事。
    pub route_rejects: u64,
    /// 其中 `method: drop` 的次数（等待名额满、改成立即拒绝的也算）。
    pub route_drops: u64,

    /// socks 入站从 socket 读到的包，含校验没通过的。
    pub udp_socks_received: u64,
    /// socks 来源不符或包头错误。
    pub udp_socks_invalid: u64,
    /// direct 入站从 socket 读到的包。
    pub udp_direct_received: u64,
    /// tproxy 入站从 socket 读到的包。
    pub udp_tproxy_received: u64,
    /// tproxy 入站丢掉的包：没有原目标、被截断、直接发到监听端口，或者回包的源地址不能伪造（本机、组播……）。
    pub udp_tproxy_invalid: u64,
    /// TUN 解析出的 UDP 包，分片重组后算一个，含 system-dns。
    pub udp_tun_received: u64,
    /// TUN 目标地址不可转发。
    pub udp_tun_filtered: u64,
    /// 已有映射的收包队列满。
    pub udp_mapping_queue_rejects: u64,
    /// 路由、嗅探或建通道时，flow 暂存的包已满。
    pub udp_pending_rejects: u64,
    /// 单个映射里的路由、flow、独占通道或 DNS 名额满时丢的包。
    pub udp_mapping_limit_rejects: u64,
    /// 路由拒绝的包，含命中已记住的判决。
    pub udp_route_denied: u64,
    /// 路由或建通道失败时丢掉的暂存包，含全局通道名额满。
    pub udp_setup_drops: u64,
    /// 映射交给通道的包，含进入发送队列的。
    pub udp_channel_sent: u64,
    /// 映射交给通道失败，含通道当场报告的队列满和发包错误。
    pub udp_channel_send_failures: u64,
    /// 流上报文通道的发送队列满。
    pub udp_channel_queue_rejects: u64,
    /// 映射从通道收到的完整回包。
    pub udp_channel_received: u64,
    /// 通道丢掉的无效包或可忽略的错误，以及过期地址的回包。
    pub udp_channel_discarded: u64,
    /// WireGuard 和 QUIC 交给外层 socket 或下一跳的包，含控制包。
    pub udp_outer_sent: u64,
    /// 外层发送失败，等待可写后会重试的不算。
    pub udp_outer_send_failures: u64,
    /// WireGuard 和 QUIC 从外层收到的包，含控制包。
    pub udp_outer_received: u64,
    /// WireGuard 验证或解密失败。
    pub udp_wg_decrypt_failures: u64,
    /// 解密后源地址不在对端允许的范围内，或内层包超过 MTU。
    pub udp_wg_filtered: u64,
    /// WireGuard UDP 通道的回包队列满。
    pub udp_wg_queue_rejects: u64,
    /// hysteria2 会话的回包队列满。
    pub udp_hy2_session_queue_rejects: u64,
    /// QUIC 驱动的 datagram 发送队列满，拒绝的新报文。
    pub udp_hy2_datagram_queue_rejects: u64,
    /// 双向过载时临时缩短发送队列，拒绝的 datagram 数。
    pub udp_hy2_datagram_pressure_rejects: u64,
    /// QUIC 发送缓冲满时挤掉的旧 datagram。
    pub udp_hy2_datagram_evictions: u64,
    /// 驱动提交给 QUIC 的 datagram 数，分片分别算。
    pub udp_hy2_datagrams_submitted: u64,
    /// 驱动提交时 QUIC 拒收的报文（如路径 MTU 变小）。
    pub udp_hy2_datagram_send_failures: u64,
    /// QUIC 交给 hysteria2 的 datagram 数，重组前计。
    pub udp_hy2_datagrams_received: u64,
    /// 成功交给客户端 socket 或网卡的 UDP 回包。
    pub udp_client_sent: u64,
    /// UDP 回包组包或发回客户端失败。
    pub udp_client_send_failures: u64,
}
