//! Tunnel：执行路由的结果。入站只和它打交道，分两步：
//!
//! 1. [`Tunnel::connect`]：路由，并准备好对端（连上出站，或者确定由 DNS 模块回答）
//! 2. 入站向客户端回复成功（socks5 要等连上之后才能回复，所以要分成两步）
//! 3. [`Tunnel::serve`]：在客户端和对端之间转发，直到连接结束
//!
//! 连接统计、"关闭所有连接"（[`Tunnel::reset`]）也放在这里，入站不用各自实现。
//!
//! UDP 没有连接，按 flow 处理，见 [`udp`]。
//!
//! 内核起的任务都经过 [`Tunnel::track`] 登记，[`Instance::stop`](crate::Instance::stop) 靠它等所有任务真正结束。

mod udp;

pub use self::udp::UdpSession;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TrackedFuture;

use crate::config::LimitsConfig;
use crate::dial::Stream;
use crate::dns::Dns;
use crate::route::{Action, Router};
use crate::session::Metadata;

/// 从开始路由到连接建立，最多花多久。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 劫持的 DNS 连接上，多久没有收到一个完整的新查询就关闭（RFC 7766 建议几秒到几十秒）。
/// 写应答也用这个限时。
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Tunnel {
    router: Router,
    dns: Dns,
    /// UDP NAT 映射的名额，每个映射拿一个，结束时还回来。
    udp_mappings: Arc<Semaphore>,
    /// UDP 排队缓冲的预算，一个字节一个名额。
    udp_buffer: Arc<Semaphore>,
    udp_timeout: Duration,
    /// TCP 连接的名额，每条连接拿一个，结束时还回来。
    tcp_connections: Arc<Semaphore>,
    tasks: TaskTracker,
    /// [`reset`](Self::reset) 时发一次，正在转发的连接、UDP 映射收到后结束。
    resets: watch::Sender<()>,
}

/// 客户端将要和谁通信。
pub enum Peer {
    /// 出站连好的流。
    Remote(Stream),
    /// 被劫持的 DNS 查询，由 DNS 模块回答。
    Dns,
}

impl Tunnel {
    /// 组装和校验在 config::build 里做。
    pub fn new(router: Router, dns: Dns, limits: &LimitsConfig) -> Self {
        Tunnel {
            router,
            dns,
            udp_mappings: Arc::new(Semaphore::new(limits.udp_mappings)),
            udp_buffer: Arc::new(Semaphore::new(limits.udp_buffer)),
            udp_timeout: limits.udp_timeout,
            tcp_connections: Arc::new(Semaphore::new(limits.tcp_connections)),
            tasks: TaskTracker::new(),
            resets: watch::Sender::new(()),
        }
    }

    /// 关闭所有正在转发的连接和 UDP 映射。默认网卡换了时调用（和 sing-box 一样）：
    /// 它们的 socket 绑的还是旧网卡、用的还是旧地址，留着只会一直卡到超时。
    /// 客户端会重连，UDP 的下一个包重新建映射；还在建立中的连接不管，它们有自己的时限。
    #[cfg_attr(not(desktop), allow(dead_code))]
    pub fn reset(&self) {
        self.resets.send_replace(());
    }

    /// 等下一次 [`reset`](Self::reset)。之前的不算。
    fn reset_signal(&self) -> impl Future<Output = ()> + use<> {
        let mut resets = self.resets.subscribe();
        async move {
            // 发送端归 Tunnel，Tunnel 活着就不会出错
            let _ = resets.changed().await;
        }
    }

    /// 登记一个要放进任务里跑的 future。任务归谁所有、谁来取消还是照旧（JoinSet），
    /// 这里只负责让 [`shutdown`](Self::shutdown) 能等到它真正结束（被取消的任务也要等它被 drop）。
    pub fn track<F: Future>(&self, future: F) -> TrackedFuture<F> {
        self.tasks.track_future(future)
    }

    /// 等所有登记过的任务结束。调用前要先取消它们（停掉入站），否则会一直等下去。
    pub async fn shutdown(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }

    /// UDP 映射多久没有客户端发出的包就结束，见 [`LimitsConfig::udp_timeout`]。
    pub fn udp_timeout(&self) -> Duration {
        self.udp_timeout
    }

    /// 给一条新的 TCP 连接拿名额，连接结束时 drop。名额用完时返回 None，入站应当关闭这条连接。
    pub fn tcp_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.tcp_connections.clone().try_acquire_owned().ok()
    }

    /// 整个过程（路由时的解析、出站的解析、TCP 连接、代理握手）共用一个时限。
    pub async fn connect(&self, meta: &mut Metadata) -> io::Result<Peer> {
        match tokio::time::timeout(CONNECT_TIMEOUT, self.route_and_connect(meta)).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("连接 {} 超时", meta.dst),
            )),
        }
    }

    async fn route_and_connect(&self, meta: &mut Metadata) -> io::Result<Peer> {
        match self.route(meta).await {
            Action::Forward(outbound) => Ok(Peer::Remote(outbound.connect(meta, &self.dns).await?)),
            Action::HijackDns => Ok(Peer::Dns),
        }
    }

    /// 路由并记一条日志。TCP 连接和 UDP flow 共用。
    async fn route(&self, meta: &mut Metadata) -> &Action {
        // 规则可能改写目标（override），日志里两个都要
        let original = meta.dst.clone();
        let action = self.router.route(meta, &self.dns).await;
        let m = &*meta;
        let dst = if m.dst == original {
            original.to_string()
        } else {
            format!("{original} (override {})", m.dst)
        };
        match &m.resolved {
            Some(r) => tracing::info!(
                "[{}] {} {} => {dst} ({:?} @{}) -> {action}",
                m.inbound,
                m.network,
                m.source,
                r.ips,
                r.server.tag
            ),
            None => tracing::info!(
                "[{}] {} {} => {dst} -> {action}",
                m.inbound,
                m.network,
                m.source
            ),
        }
        action
    }

    /// 在客户端和对端之间转发，直到连接结束。
    pub async fn serve<S>(&self, meta: &Metadata, peer: Peer, client: &mut S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match peer {
            // 一边关闭写方向后，另一个方向继续转发，直到两边都结束
            Peer::Remote(mut remote) => {
                tokio::select! {
                    copied = tokio::io::copy_bidirectional(client, &mut remote) => copied.map(drop),
                    () = self.reset_signal() => Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "网络变了，关闭连接",
                    )),
                }
            }
            Peer::Dns => self.serve_dns(meta, client).await,
        }
    }

    /// 在 TCP 上回答 DNS 查询（RFC 1035 4.2.2）：每个报文前面有 2 字节的长度。
    /// 一条连接上可以连续问多次，一次回答一个。
    async fn serve_dns<S>(&self, meta: &Metadata, client: &mut S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            // 整个查询（长度和内容）都要在限时内收到，只发了一半就不动的客户端也会被关掉
            let read = async {
                let len = client.read_u16().await?;
                let mut request = vec![0u8; len.into()];
                client.read_exact(&mut request).await?;
                io::Result::Ok(request)
            };
            let request = match tokio::time::timeout(DNS_IDLE_TIMEOUT, read).await {
                Ok(Ok(request)) => request,
                // 客户端问完了，正常关闭
                Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            };

            let response = self.dns.exchange(&request, &meta.inbound).await?;
            let len = u16::try_from(response.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DNS 应答太长"))?;
            let mut framed = Vec::with_capacity(2 + response.len());
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(&response);
            // 客户端不读、缓冲区满了时，也不能一直挂着
            tokio::time::timeout(DNS_IDLE_TIMEOUT, client.write_all(&framed))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS 应答写不出去"))??;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Address, Network};

    /// reset 关掉正在转发的连接，之后的连接不受之前的 reset 影响。
    #[tokio::test]
    async fn reset_closes_connections() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let serve = |tunnel: Arc<Tunnel>| {
            let addr = "127.0.0.1:1".parse().unwrap();
            let meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
            let (mut client, client_end) = tokio::io::duplex(64);
            let (remote, remote_end) = tokio::io::duplex(64);
            tokio::spawn(async move {
                // 两头都开着、不发东西，连接自己不会结束
                let _ends = (client_end, remote_end);
                tunnel
                    .serve(&meta, Peer::Remote(Box::new(remote)), &mut client)
                    .await
            })
        };
        let first = serve(tunnel.clone());
        tokio::task::yield_now().await;
        tunnel.reset();
        let e = first.await.unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);

        let second = serve(tunnel.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "之前的 reset 不算");
        second.abort();
    }
}
