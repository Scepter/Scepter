//! 在连接上问上游：`tcp://`、`tls://`（DoT）、`https://`（DoH），以及 `udp://` 上游的 TCP（截断后重查、TCP 来的客户端查询）。
//! 见 docs/design/dns-transport.md 第 4 到 6 节。
//!
//! 一条连接同一时间只跑一个查询，用完、检查过的还回池里（[`Pool`]）。连接可以经过 detour 选中的节点
//! （[`Route`]，docs/design/dns-detour.md），池里的空闲连接按经过的节点分开。
//!
//! 这里只管一条连接上的事；什么时候拿名额、旧连接坏了要不要重拨，由 `Dns` 的 `send` 安排（第 4 节）。

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::Dns;
use super::https;
use super::message;
use super::pool::{Pool, Slot};
use crate::budget::Budget;
use crate::dial::{Dialer, Packet, Stream};
use crate::outbound::Picked;
use crate::session::{Address, Dial};
use crate::transport::tls::Connector;

/// 报文最短 12 字节（头部）。
const MIN_MESSAGE: usize = 12;

pub enum Protocol {
    Tcp,
    Tls(Connector),
    Https(Connector, https::Target),
}

/// 一台流式上游。
pub struct Upstream {
    addr: SocketAddr,
    dialer: Dialer,
    protocol: Protocol,
    pool: Arc<Pool>,
}

/// 一次交换失败。`stale`：还没收到应答的任何字节，连接就坏了（写失败、对方关了、reset），
/// 借来的旧连接这样失败多半是服务器关了空闲连接，值得用新连接再试一次。
pub struct Failure {
    pub error: io::Error,
    pub stale: bool,
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Failure {
            error,
            stale: false,
        }
    }
}

/// 连接坏了的那几种错误（对方关闭、reset）。
pub(super) fn broken(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// 怎么到上游：本机直接连，或者经过 detour 选中的节点（docs/design/dns-detour.md）。一次交换选一次。
pub enum Route {
    Direct,
    Node(Picked),
}

impl Route {
    /// 经过的节点和它的 detour 路径（池里的空闲连接按它分，docs/design/layers.md 第 3 节），直连是 None。
    pub fn via(&self) -> Option<Vec<String>> {
        match self {
            Route::Direct => None,
            Route::Node(picked) => Some(picked.path()),
        }
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Route::Direct => f.write_str("直连"),
            Route::Node(picked) => picked.fmt(f),
        }
    }
}

impl Upstream {
    pub fn new(addr: SocketAddr, dialer: Dialer, protocol: Protocol) -> Self {
        Upstream {
            addr,
            dialer,
            protocol,
            pool: Arc::default(),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// 等一个连接名额。先等它再占全局的查询名额（docs/design/dns-transport.md 4.3）。
    pub async fn slot(&self) -> Slot {
        self.pool.slot().await
    }

    /// 有空的连接名额就拿，没有时不等。
    pub fn try_slot(&self) -> Option<Slot> {
        self.pool.try_slot()
    }

    pub fn reset(&self) {
        self.pool.reset();
    }

    /// 现在的网络代次，配合 [`unless_reset`](Self::unless_reset) 用。
    pub fn generation(&self) -> u64 {
        self.pool.generation()
    }

    /// 在 `work` 和换网之间竞速：代次不再是 `generation`（换了网）就放弃 `work`，让出全局的查询名额。
    pub async fn unless_reset<T>(
        &self,
        generation: u64,
        work: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        // 换网优先：已经换了网时，就算旧网上的应答也到了，也不用它
        tokio::select! {
            biased;
            () = self.pool.reset_since(generation) => Err(network_changed()),
            result = work => result,
        }
    }

    /// 同 [`unless_reset`](Self::unless_reset)，代次是拿到 `slot` 时的：准备路径（经代理拨号）、等全局名额、收发都在里面。
    pub async fn guarded<T>(
        &self,
        slot: &Slot,
        work: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        tokio::select! {
            biased;
            () = self.pool.reset_after(slot) => Err(network_changed()),
            result = work => result,
        }
    }

    pub fn close(&self) {
        self.pool.close();
    }

    /// 从池里借一条经过同一个节点（`route`）的空闲连接。
    pub fn take(&self, slot: &Slot, route: &Route) -> Option<Stream> {
        self.pool.take(slot, route.via().as_deref())
    }

    /// 建一条新连接：TCP（本机直连，或者经过选中的节点），再按协议做 **DNS 服务器自己的** TLS。
    /// 经过节点时要 `dns`：节点可能要解析自己的域名、查 ECH（这时不能拿着全局的查询名额，见 dns-detour.md 第 4 节）。
    pub async fn open(&self, route: &Route, dns: Option<&Dns>) -> io::Result<Stream> {
        let tcp: Stream = match route {
            Route::Direct => Box::new(self.dialer.tcp(self.addr).await?),
            Route::Node(picked) => {
                let dst = Address::Ip(self.addr);
                connect_node(picked, &dst, dns.expect("经过节点时有 DNS")).await?
            }
        };
        Ok(match &self.protocol {
            Protocol::Tcp => tcp,
            Protocol::Tls(tls) | Protocol::Https(tls, _) => Box::new(tls.connect(tcp).await?),
        })
    }

    /// 在 `stream` 上问一次：`request` 的 ID、问题和应答对得上（[`message::check_header`]）才交给 `parse`，截断的也交。
    /// 连接等 `parse` 有了结果才还回池（记着经过 `route`）：报文格式不对（[`io::ErrorKind::InvalidData`]）的连接不再用，
    /// 服务器明确报错（错误码）的照样还回去。失败时 [`Failure::stale`] 说明要不要用新连接再试（由调用方决定）。
    pub async fn exchange_on<T>(
        &self,
        slot: &Slot,
        route: &Route,
        stream: Stream,
        request: &[u8],
        parse: impl Fn(&[u8]) -> io::Result<T>,
    ) -> Result<T, Failure> {
        // DoH 的报文 ID 用 0（RFC 8484 4.1：HTTP 缓存按请求内容认），应答的 ID 也要是 0，返回前换回来
        let mut owned;
        let wire = match self.protocol {
            // 签过名的（SIG(0) 连头部一起签）不改 ID
            Protocol::Https(..) if message::id(request) != Some(0) && !message::signed(request) => {
                owned = request.to_vec();
                message::set_id(&mut owned, 0);
                &owned[..]
            }
            _ => request,
        };
        let (mut response, stream) = self.round_trip(stream, wire).await?;
        if let Some(id) = message::id(request) {
            message::set_id(&mut response, id);
        }
        let result = parse(&response);
        let malformed = matches!(&result, Err(e) if e.kind() == io::ErrorKind::InvalidData);
        if let Some(stream) = stream.filter(|_| !malformed) {
            self.pool.put(slot, route.via().as_deref(), stream);
        }
        Ok(result?)
    }

    /// 在一条新的 TCP 连接（[`open`](Self::open) 建的）上问一次，问完就关（`udp://` 上游的应答截断后重查用）。
    pub async fn once(&self, mut stream: Stream, request: &[u8]) -> io::Result<Vec<u8>> {
        write_frame(&mut stream, request).await?;
        let response = read_frame(&mut stream).await?;
        message::check_header(request, &response)?;
        Ok(response)
    }

    /// 发一个查询、收一个应答。连接还能接着用时一起返回。
    async fn round_trip(
        &self,
        mut stream: Stream,
        request: &[u8],
    ) -> Result<(Vec<u8>, Option<Stream>), Failure> {
        let (mut response, reusable) = match &self.protocol {
            Protocol::Tcp | Protocol::Tls(_) => {
                write_frame(&mut stream, request).await.map_err(stale)?;
                let response = read_frame_first(&mut stream).await?;
                (response, true)
            }
            Protocol::Https(_, target) => {
                let reply = https::round_trip(&mut stream, target, request).await?;
                let mut body = reply.body;
                if reply.age > 0 {
                    message::age(&mut body, reply.age)?;
                }
                (body, reply.reusable)
            }
        };
        message::check_header(request, &response)?;
        let stream = reusable.then_some(stream);
        response.shrink_to_fit();
        Ok((response, stream))
    }
}

/// 经过节点连 `dst`（DNS 上游的 IP）。不走路由（docs/design/dns-detour.md 第 7 节）。
///
/// 装箱成 `dyn Future + Send` 是为了切开类型上的递归：发查询 → 经节点拨号 → 节点解析自己、查 ECH → 发查询。
/// 不切开的话编译器推不出整个 future 是 `Send`。
pub(super) fn connect_node<'a>(
    picked: &'a Picked,
    dst: &'a Address,
    dns: &'a Dns,
) -> Pin<Box<dyn Future<Output = io::Result<Stream>> + Send + 'a>> {
    Box::pin(async move {
        let dial = Dial {
            dst,
            inbound: None,
            resolved: None,
        };
        picked.connect(dial, dns).await
    })
}

/// 经过节点建一个 UDP 报文通道，发往 `dst`（DNS 上游）。装箱的原因同 [`connect_node`]。
pub(super) fn connect_node_packet<'a>(
    picked: &'a Picked,
    dst: SocketAddr,
    target: &'a Address,
    dns: &'a Dns,
    budget: &'a Budget,
) -> Pin<Box<dyn Future<Output = io::Result<Packet>> + Send + 'a>> {
    Box::pin(picked.connect_packet(dns, Some(dst), target, budget))
}

fn network_changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "网络变了，放弃旧网络上的 DNS 查询",
    )
}

/// 写失败：连接已经坏了。
fn stale(error: io::Error) -> Failure {
    Failure {
        stale: broken(&error),
        error,
    }
}

impl From<https::Failure> for Failure {
    fn from(f: https::Failure) -> Self {
        Failure {
            stale: f.stale,
            error: f.error,
        }
    }
}

/// 读应答，还没读到任何字节就断了的算 `stale`。
async fn read_frame_first<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, Failure> {
    let first = stream.read_u8().await.map_err(stale)?;
    let second = stream.read_u8().await?;
    read_body(stream, u16::from_be_bytes([first, second]))
        .await
        .map_err(Failure::from)
}

/// 写一个报文：2 字节大端长度 + 内容（RFC 1035 4.2.2），写完 flush。
pub async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, message: &[u8]) -> io::Result<()> {
    let len = u16::try_from(message.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS 报文太长"))?;
    // 长度和内容一起写：分两次写的话 TLS 会发两个记录，没关 Nagle 的话还要多等
    let mut framed = Vec::with_capacity(2 + message.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(message);
    stream.write_all(&framed).await?;
    stream.flush().await
}

/// 读一个报文：先读 2 字节长度，再读满。按声明的长度分配，不预先分配 64 KiB。
pub async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let len = stream.read_u16().await?;
    read_body(stream, len).await
}

async fn read_body<S: AsyncRead + Unpin>(stream: &mut S, len: u16) -> io::Result<Vec<u8>> {
    let len = usize::from(len);
    if len < MIN_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DNS 报文只有 {len} 字节"),
        ));
    }
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let message = [7u8; 20];
        write_frame(&mut a, &message).await.unwrap();
        assert_eq!(read_frame(&mut b).await.unwrap(), message);

        // 太短的报文
        a.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
        assert_eq!(
            read_frame(&mut b).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // 半帧后断开
        a.write_all(&[0, 20, 1, 2]).await.unwrap();
        drop(a);
        assert_eq!(
            read_frame(&mut b).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn first_byte_eof_is_stale() {
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        assert!(read_frame_first(&mut b).await.err().unwrap().stale);

        // 读到了一部分再断开：不能算 stale，服务器可能已经处理了这个查询
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0]).await.unwrap();
        drop(a);
        assert!(!read_frame_first(&mut b).await.err().unwrap().stale);
    }
}
