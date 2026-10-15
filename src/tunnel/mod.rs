//! Tunnel：执行路由的结果。入站只和它打交道，分两步：
//!
//! 1. [`Tunnel::connect`]：路由，并准备好对端（连上出站，或者确定由 DNS 模块回答）
//! 2. 入站向客户端回复成功（socks5 要等连上之后才能回复，所以要分成两步）
//! 3. [`Tunnel::serve`]：在客户端和对端之间转发，直到连接结束
//!
//! 以后的连接统计、"关闭所有连接"也放在这里，入站不用各自实现。
//!
//! UDP 没有连接，按 flow 处理，见 [`udp`]。

mod udp;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;

use crate::dial::Stream;
use crate::dns::Dns;
use crate::route::{Action, Router};
use crate::session::Metadata;

/// 从开始路由到连接建立，最多花多久。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 劫持的 DNS 连接上，多久没有收到一个完整的新查询就关闭（RFC 7766 建议几秒到几十秒）。
/// 写应答也用这个限时。
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// 整个内核最多同时有多少个 UDP NAT 映射（每个来源一个）。所有入站共用这个上限。
const MAX_UDP_MAPPINGS: usize = 256;
/// 整个内核排队中的 UDP 包（还没发出去的、还没交给入站的）最多占多少字节，超出就丢包。
/// 各处的队列只限包数，包最大 64 KiB，靠这个保证最坏情况的内存。
const UDP_BUFFER: usize = 8 * 1024 * 1024;

pub use udp::IDLE_TIMEOUT as UDP_IDLE_TIMEOUT;

pub struct Tunnel {
    router: Router,
    dns: Dns,
    /// UDP NAT 映射的名额，每个映射拿一个，结束时还回来。
    udp_mappings: Arc<Semaphore>,
    /// UDP 排队缓冲的预算，一个字节一个名额。
    udp_buffer: Arc<Semaphore>,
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
    pub fn new(router: Router, dns: Dns) -> Self {
        Tunnel {
            router,
            dns,
            udp_mappings: Arc::new(Semaphore::new(MAX_UDP_MAPPINGS)),
            udp_buffer: Arc::new(Semaphore::new(UDP_BUFFER)),
        }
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
                tokio::io::copy_bidirectional(client, &mut remote).await?;
                Ok(())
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
