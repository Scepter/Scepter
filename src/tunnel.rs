//! Tunnel：执行路由的结果。入站只和它打交道，分两步：
//!
//! 1. [`Tunnel::connect`]：路由，并准备好对端（连上出站，或者确定由 DNS 模块回答）
//! 2. 入站向客户端回复成功（socks5 要等连上之后才能回复，所以要分成两步）
//! 3. [`Tunnel::serve`]：在客户端和对端之间转发，直到连接结束
//!
//! 以后的连接统计、"关闭所有连接"也放在这里，入站不用各自实现。

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::dial::Stream;
use crate::dns::Dns;
use crate::route::{Action, Router};
use crate::session::Metadata;

/// 从开始路由到连接建立，最多花多久。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 劫持的 DNS 连接上，多久没有新查询就关闭（RFC 7766 建议几秒到几十秒）。
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Tunnel {
    router: Router,
    dns: Dns,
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
        Tunnel { router, dns }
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
        let action = self.router.route(meta, &self.dns).await;
        let m = &*meta;
        match &m.resolved {
            Some(r) => tracing::info!(
                "[{}] {} => {} ({:?} @{}) -> {action}",
                m.inbound,
                m.source,
                m.dst,
                r.ips,
                r.server.tag
            ),
            None => tracing::info!("[{}] {} => {} -> {action}", m.inbound, m.source, m.dst),
        }
        match action {
            Action::Forward(outbound) => Ok(Peer::Remote(outbound.connect(meta, &self.dns).await?)),
            Action::HijackDns => Ok(Peer::Dns),
        }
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
            let len = match tokio::time::timeout(DNS_IDLE_TIMEOUT, client.read_u16()).await {
                Ok(Ok(len)) => len,
                // 客户端问完了，正常关闭
                Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            };
            let mut request = vec![0u8; len.into()];
            client.read_exact(&mut request).await?;

            let response = self.dns.exchange(&request, &meta.inbound).await?;
            let len = u16::try_from(response.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DNS 应答太长"))?;
            let mut framed = Vec::with_capacity(2 + response.len());
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(&response);
            client.write_all(&framed).await?;
        }
    }
}
