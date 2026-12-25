//! TCP 连接的执行：[`Tunnel::connect`] 路由并准备好对端，[`Tunnel::serve`] 转发到结束。
//! 嗅探（读首包再续判）、劫持的 DNS、`method: drop` 的等待都在这里。

use std::fmt;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;

use super::connections::{Counted, Handle, Reason, Registration};
use super::dispatch::{Paused, Target, closed};
use super::{CONNECT_TIMEOUT, Reject, Tunnel, relay};
use crate::dial::Stream;
use crate::dns::Via;
use crate::health::Key;
use crate::route::RejectMethod;
use crate::session::Metadata;
use crate::sniff::{Found, Protocols, Sniffed};
use crate::transport::tls::NoCloseNotify;

/// `method: drop` 的 TCP 连接最多挂多久（从判决起，收到数据不续期），docs/design/reject.md 第 4 节。
pub const DROP_WAIT: Duration = Duration::from_secs(30);
/// 劫持的 DNS 连接上，多久没有收到一个完整的新查询就关闭（RFC 7766 建议几秒到几十秒）。
/// 写应答也用这个限时。
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// 客户端将要和谁通信。
pub enum Peer {
    /// 出站连好的流。
    Remote(Stream),
    /// 被劫持的 DNS 查询，由 DNS 模块回答。
    Dns,
    /// 被规则拒绝。`drop` 时带着等待（[`DropWait`]）；等待名额满了的已经改成 `default`。
    Reject(RejectMethod, Option<DropWait>),
    /// 路由停在嗅探规则，还没拨号：[`Tunnel::serve`] 读首包、续判、拨号（docs/design/sniff.md 4.1）。
    /// 带着路由开始时定的期限。
    Sniff(Box<Paused>, tokio::time::Instant),
}

/// 一条 `method: drop` 的 TCP 连接的等待，判决时就定下：名额、截止时间、换网通知都从判决起算，
/// 不会因为入站在 connect 和 serve 之间耽搁了而晚开始、错过这期间的换网。
pub struct DropWait {
    _permit: OwnedSemaphorePermit,
    deadline: tokio::time::Instant,
    reset: Pin<Box<dyn Future<Output = ()> + Send>>,
}

/// [`Tunnel::connect`] 的结果：对端，和这条连接在连接表里的登记（交给 [`Tunnel::serve`]，转发结束时关账）。
pub struct Connected {
    pub(super) peer: Peer,
    pub(super) conn: Registration,
}

impl Connected {
    /// 被规则拒绝时是实际的方法（`drop` 等待名额满了的已经是 `default`）。入站据此回复：
    /// socks5 在 `default` 时回复 `0x02`、`drop` 时不回复；裸 TCP 在 `default` 时零 linger 关闭（RST）。
    /// 之后都照常交给 [`Tunnel::serve`]：`drop` 在那里等。
    pub fn rejected(&self) -> Option<RejectMethod> {
        match self.peer {
            Peer::Reject(method, _) => Some(method),
            _ => None,
        }
    }
}

impl Tunnel {
    /// 登记进连接表，路由并连上对端。整个过程（路由时的解析、出站的解析、TCP 连接、代理握手）共用一个时限。
    /// 期间被请求关闭（[`Control::close_connection`](crate::Control::close_connection)）就停下。
    pub async fn connect(&self, meta: &mut Metadata) -> io::Result<Connected> {
        let mut conn = self.shared.open_record(meta);
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        let handle = conn.handle().clone();
        let mode = self.router.current_mode();
        let target = tokio::select! {
            target = self.route_until(meta, &handle, mode, deadline) => target,
            () = handle.closed() => Err(closed()),
        };
        match target {
            Ok(target) => self.connect_routed(meta, conn, target, deadline).await,
            Err(e) => {
                conn.fail(&e);
                Err(e)
            }
        }
    }

    /// 路由已经做完（TUN 在 SYN 上做的，inbound/tun/judge.rs）：按结果连上对端。`conn` 是路由时登记的记录，
    /// `deadline` 是路由开始时定下的期限（路由和拨号共用一个时限）。
    pub(crate) async fn connect_routed(
        &self,
        meta: &Metadata,
        mut conn: Registration,
        target: Target,
        deadline: tokio::time::Instant,
    ) -> io::Result<Connected> {
        let handle = conn.handle().clone();
        let result = tokio::select! {
            result = self.dial(meta, target, deadline) => result,
            () = handle.closed() => Err(closed()),
        };
        match result {
            // 拒绝不算连上：留在 connecting，直接记成 rejected（没走到 serve 也是）
            Ok(peer @ Peer::Reject(..)) => {
                handle.rejected();
                conn.end(Reason::Rejected);
                Ok(Connected { peer, conn })
            }
            // 还在连接中：serve 读首包、续判、拨号
            Ok(peer @ Peer::Sniff(..)) => {
                conn.fail(&"还没读到首包就结束了");
                Ok(Connected { peer, conn })
            }
            Ok(peer) => {
                handle.established(true);
                // 没走到 serve 就结束（比如 socks5 回复成功时客户端断了）算出错；serve 会改成实际的结果
                conn.fail(&"还没开始转发就结束了");
                Ok(Connected { peer, conn })
            }
            Err(e) => {
                conn.fail(&e);
                Err(e)
            }
        }
    }

    /// 按路由结果准备对端：拨号，或者劫持、拒绝。
    async fn dial(
        &self,
        meta: &Metadata,
        target: Target,
        deadline: tokio::time::Instant,
    ) -> io::Result<Peer> {
        let picked = match target {
            Target::Forward(picked) => picked,
            Target::Dns => return Ok(Peer::Dns),
            Target::Sniff(paused) => return Ok(Peer::Sniff(paused, deadline)),
            Target::Reject(method) => {
                self.shared.count_reject(method);
                if method == RejectMethod::Default {
                    return Ok(Peer::Reject(method, None));
                }
                // 等待的名额满了就立即拒绝，否则高频的 drop 会把 TCP 名额长期占满（docs/design/reject.md 第 4 节）
                return Ok(match self.shared.drop_waits.take() {
                    Some(permit) => Peer::Reject(
                        method,
                        Some(DropWait {
                            _permit: permit,
                            deadline: tokio::time::Instant::now() + DROP_WAIT,
                            reset: Box::pin(self.shared.network.next()),
                        }),
                    ),
                    None => {
                        self.shared.reject(Reject::TcpDropWait);
                        Peer::Reject(RejectMethod::Default, None)
                    }
                });
            }
        };
        // 拨号超时也要知道是哪个节点，见下面
        let result =
            match tokio::time::timeout_at(deadline, picked.connect(meta.dial(), &self.dns)).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("连接 {} 超时", meta.dst),
                )),
            };
        if result.is_err() {
            // 节点可能坏了：经过的自动分组按自己的条件测它一次（有频率限制）。
            // 不直接标记不通，一个目标连不上不代表节点坏了
            // detour 路径上每一跳经过的自动分组也一样（docs/design/layers.md 第 3 节）：测的是那一跳的节点
            let mut hop = Some(&picked);
            while let Some(p) = hop {
                for group in p.groups.iter().filter(|g| g.is_auto()) {
                    self.checker.passive(Key {
                        node: p.node.clone(),
                        condition: group.condition().clone(),
                    });
                }
                hop = p.via.as_deref();
            }
        }
        result.map(Peer::Remote)
    }

    /// 在客户端和对端之间转发，直到连接结束（或者被请求关闭），按结束的方式关账。
    /// 字节数按客户端这一侧算（[`Counted`]）。
    pub async fn serve<S>(
        &self,
        meta: &mut Metadata,
        connected: Connected,
        client: &mut S,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Connected { peer, mut conn } = connected;
        // 停在嗅探的：读首包、续判、拨号。读出的字节之后回放给对端（或 DNS 劫持）
        let mut first = Vec::new();
        let peer = match peer {
            Peer::Sniff(paused, deadline) => {
                let handle = conn.handle().clone();
                // 关闭请求放在前面：已经受理的关闭不再续判、记拒绝、拨号
                let resolved = tokio::select! {
                    biased;
                    () = handle.closed() => Err(closed()),
                    // 前一段是按原来的网络判的，不能接着用
                    e = self.interrupted(conn.epoch()) => {
                        conn.end(Interrupted::reason(&e));
                        return Err(relay::Cut::wrap(e));
                    }
                    peer = self.sniff_and_dial(meta, &handle, paused, deadline, client, &mut first) => peer,
                };
                match resolved {
                    Ok(peer @ Peer::Reject(..)) => {
                        handle.rejected();
                        conn.end(Reason::Rejected);
                        // `default`：交给入站零 linger 关闭（RST），见 [`RejectedAfterSniff`]
                        if let Peer::Reject(RejectMethod::Default, _) = peer {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                RejectedAfterSniff,
                            ));
                        }
                        peer
                    }
                    Ok(peer) => {
                        handle.established(true);
                        peer
                    }
                    Err(e) => {
                        conn.fail(&e);
                        return Err(e);
                    }
                }
            }
            peer => peer,
        };
        if let Peer::Reject(_, wait) = peer {
            // 已经记成 rejected，被打断时改成相应的原因
            if let Some(wait) = wait {
                drop(first);
                let handle = conn.handle().clone();
                tokio::select! {
                    // 客户端发的数据读出来丢掉，不算流量
                    () = drain(client) => {}
                    () = tokio::time::sleep_until(wait.deadline) => {}
                    () = wait.reset => conn.end(Reason::NetworkChanged),
                    () = self.lifetime.cut.cancelled() => conn.end(Reason::Reloaded),
                    () = handle.closed() => conn.end(Reason::Closed),
                }
            }
            return Ok(());
        }
        // 开始转发了：connect 预设的"还没开始转发"不再适用。被 abort（内核停止）时就按 done / stopped 记
        conn.end(Reason::Done);
        let handle = conn.handle().clone();
        let mut client = Rewind::new(first, client);
        let mut client = Counted::new(&mut client, &handle);
        let result = match peer {
            // 一边关闭写方向后，另一个方向继续转发，直到两边都结束。换网从登记时算：路由、拨号期间换了网，
            // socket 绑的可能是旧网卡，一开始转发就结束
            Peer::Remote(mut remote) => tokio::select! {
                copied = relay::copy_bidirectional(&mut client, &mut remote, self.relay_buffer, self.interrupted(conn.epoch())) => match copied {
                    // 半关闭以后太久没有数据（relay.rs 的 HALF_CLOSE_IDLE）：空闲结束，记成 idle，不算出错。
                    // 发给客户端的都交完了就正常关；客户端还在等数据时把错误交给入站，让它用 RST 关（needs_reset），
                    // 免得客户端读到 EOF、把截断的回复当成完整的
                    Err(e) if let Some(to_client_done) = relay::HalfClosedIdle::of(&e).map(|idle| idle.to_a_done) => {
                        conn.end(Reason::Idle);
                        return if to_client_done { Ok(()) } else { Err(e) };
                    }
                    Err(e) if let Some(interrupted) = Interrupted::of(&e) => {
                        conn.end(interrupted.into());
                        return Err(e);
                    }
                    copied => copied.map(drop),
                },
                () = handle.closed() => Err(closed()),
            },
            Peer::Dns => tokio::select! {
                biased;
                () = handle.closed() => Err(closed()),
                // 换了网，这条连接不一定还该劫持
                e = self.interrupted(conn.epoch()) => {
                    conn.end(Interrupted::reason(&e));
                    return Err(e);
                }
                // 重载了：客户端再连上来，用新的 DNS 回答
                () = self.lifetime.retired.cancelled() => {
                    conn.end(Reason::Reloaded);
                    return Ok(());
                }
                result = self.serve_dns(meta, &mut client) => result,
            },
            Peer::Reject(..) | Peer::Sniff(..) => unreachable!("上面处理过了"),
        };
        if let Err(e) = &result {
            conn.fail(e);
        }
        result
    }

    /// 正在转发的连接该结束时完成，给转发当结束的原因：第 `epoch` 代网络之后换了网，
    /// 或者这份配置换下来以后又换了一次（旧的最多留一份）。
    fn interrupted(&self, epoch: u64) -> impl Future<Output = io::Error> + use<> {
        let changed = self.shared.network.since(epoch);
        let cut = self.lifetime.cut.clone();
        async move {
            let why = tokio::select! {
                () = changed => Interrupted::Network,
                () = cut.cancelled() => Interrupted::Reload,
            };
            io::Error::new(io::ErrorKind::ConnectionAborted, why)
        }
    }

    /// 读首包、嗅探，从停下的地方接着路由，再按结果拨号（docs/design/sniff.md 4.1）。读出的字节留在 `first` 里。
    async fn sniff_and_dial<S: AsyncRead + Unpin>(
        &self,
        meta: &mut Metadata,
        handle: &Handle,
        paused: Box<Paused>,
        deadline: tokio::time::Instant,
        client: &mut S,
        first: &mut Vec<u8>,
    ) -> io::Result<Peer> {
        let wait = (tokio::time::Instant::now() + paused.timeout()).min(deadline);
        let found = read_first(client, paused.protocols(), wait, first).await?;
        let target = self
            .resume_until(meta, handle, paused, found, deadline)
            .await?;
        self.dial(meta, target, deadline).await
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

            let response = self.dns.exchange(&request, &meta.inbound, Via::Tcp).await?;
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

/// [`Tunnel::serve`] 返回的这个错误要入站用 RST 结束客户端（零 linger 关闭），不能正常关：
/// - 嗅探后才被规则拒绝（`default`，[`RejectedAfterSniff`]）：已经回复过客户端，RST 才表示拒绝；
/// - 半关闭以后空闲被切断时客户端还在等数据（relay.rs 的 `HalfClosedIdle`）：正常关的话客户端读到 EOF，
///   会把截断的回复当成完整的；
/// - 转发到一半出错、换了网（relay.rs 的 `Cut`），同理。对方没发 close_notify 就关了 TLS 的除外：
///   不少服务器正常结束时也这样关，用 RST 会把完整的回复弄坏，还是正常关。
pub fn needs_reset(e: &io::Error) -> bool {
    RejectedAfterSniff::is(e)
        || relay::HalfClosedIdle::of(e).is_some_and(|idle| !idle.to_a_done)
        || relay::Cut::of(e).is_some_and(|e| !NoCloseNotify::is(e))
}

/// 换网、重载时关掉正在转发的连接，[`Tunnel::serve`] 返回的错误（包在 `ConnectionAborted` 里）。
#[derive(Clone, Copy, Debug)]
enum Interrupted {
    Network,
    Reload,
}

impl Interrupted {
    fn of(e: &io::Error) -> Option<Self> {
        let e = relay::Cut::of(e).unwrap_or(e);
        e.get_ref()?.downcast_ref().copied()
    }

    fn reason(e: &io::Error) -> Reason {
        Self::of(e).map_or(Reason::Error, Reason::from)
    }
}

impl From<Interrupted> for Reason {
    fn from(why: Interrupted) -> Self {
        match why {
            Interrupted::Network => Reason::NetworkChanged,
            Interrupted::Reload => Reason::Reloaded,
        }
    }
}

impl fmt::Display for Interrupted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Interrupted::Network => "网络变了，关闭连接",
            Interrupted::Reload => "又重载了一次配置，关闭还在用更早那份的连接",
        })
    }
}

impl std::error::Error for Interrupted {}

/// 嗅探后才被拒绝（`default`）时 [`Tunnel::serve`] 返回的错误（包在 `ConnectionRefused` 里）：这时已经回复过客户端
/// （socks5 的成功、TUN 的握手），入站零 linger 关闭，客户端看到 RST（[`needs_reset`]）。
#[derive(Debug)]
pub struct RejectedAfterSniff;

impl RejectedAfterSniff {
    pub fn is(e: &io::Error) -> bool {
        e.get_ref()
            .is_some_and(|inner| inner.is::<RejectedAfterSniff>())
    }
}

impl fmt::Display for RejectedAfterSniff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("嗅探后被规则拒绝")
    }
}

impl std::error::Error for RejectedAfterSniff {}

/// TCP 首包最多读这么多（docs/design/sniff.md 4.2）：一个最大的 TLS 记录连记录头。尽力而为，
/// 拆成多个记录的超大 ClientHello 可能读不全，就当没嗅出。
const SNIFF_LIMIT: usize = 5 + 16 * 1024;
/// 首包缓冲一开始的大小：常见的 ClientHello、HTTP 请求头都放得下。
const SNIFF_INITIAL: usize = 4 * 1024;

/// 读客户端的首段数据，边读边嗅：嗅出、确定不是、读满、到 `wait`、读到 EOF 就停（后三种算没嗅出，
/// 到 `wait` 才读到的也算）。
/// 读出的字节都留在 `first` 里。读到 EOF 也不算出错：客户端可能只是关了写方向，还在等回应，
/// 读出的字节照样转发，之后的 EOF 由转发处理。
async fn read_first<S: AsyncRead + Unpin>(
    client: &mut S,
    protocols: Protocols,
    wait: tokio::time::Instant,
    first: &mut Vec<u8>,
) -> io::Result<Option<Found>> {
    use bytes::BufMut;
    first.reserve(SNIFF_INITIAL);
    while first.len() < SNIFF_LIMIT {
        let room = SNIFF_LIMIT - first.len();
        let mut limited = (&mut *first).limit(room);
        match tokio::time::timeout_at(wait, client.read_buf(&mut limited)).await {
            Err(_) | Ok(Ok(0)) => break,
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
        }
        // 已经就绪的读会赶在时限之前返回：过了时限才到的字节照样转发，但不拿来嗅探，
        // 结果不随调度先后变
        if tokio::time::Instant::now() >= wait {
            break;
        }
        match crate::sniff::stream(first, protocols) {
            Sniffed::Found(found) => return Ok(Some(found)),
            Sniffed::No => break,
            Sniffed::More => {}
        }
    }
    Ok(None)
}

/// 客户端那一端包一层：先读出嗅探时读走的字节，再读客户端。写原样交给客户端。
struct Rewind<'a, S> {
    first: Vec<u8>,
    read: usize,
    inner: &'a mut S,
}

impl<'a, S> Rewind<'a, S> {
    fn new(first: Vec<u8>, inner: &'a mut S) -> Self {
        Rewind {
            // 什么也没读到时（服务器先说话）不留着预留的缓冲
            first: if first.is_empty() { Vec::new() } else { first },
            read: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read < this.first.len() {
            let rest = &this.first[this.read..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.read += n;
            if this.read == this.first.len() {
                this.first = Vec::new();
                this.read = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut *this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

/// `drop` 的连接在等的时候最多读客户端多少字节，见 [`drain`]。
const DRAIN_LIMIT: usize = 64 * 1024;

/// `drop` 的连接在等的时候读客户端，只为发现它走了：读到 EOF（包括只关了写方向）或出错就返回。
/// 读出的数据丢掉。读满 [`DRAIN_LIMIT`] 后不再读、一直等下去（交给上限和关闭），
/// 不一直打开接收窗口让客户端白白发数据（docs/design/reject.md 第 4 节）。
async fn drain<S: AsyncRead + Unpin>(client: &mut S) {
    let mut buf = [0u8; 2048];
    let mut read = 0;
    while read < DRAIN_LIMIT {
        let want = buf.len().min(DRAIN_LIMIT - read);
        match client.read(&mut buf[..want]).await {
            Ok(0) | Err(_) => return,
            Ok(n) => read += n,
        }
    }
    std::future::pending().await
}
