//! TCP 连接的双向转发，语义同 `tokio::io::copy_bidirectional`：一个方向读到 EOF 时 shutdown 另一端的写方向，
//! 另一个方向接着转发，两个方向都结束才返回；任一方向出错就返回。和 tokio 不同的有两点：读出错时先把这个方向
//! 写过的 flush 出去再报错（写端可能还攒着没发，见 [`Direction::poll_copy`]）；半关闭以后不无限等：
//! 一个方向读完了，两个方向连续 [`HALF_CLOSE_IDLE`] 都没有进展就结束（[`HalfClosedIdle`]）。
//!
//! 和 tokio 的不同在缓冲大小：tokio 每个方向固定 8 KiB，连接活多久占多久。这里每个方向一开始没有缓冲，
//! 先读进栈上的小缓冲（[`SMALL`]）：请求、交互式的小消息读完直接写出去，这个方向不分配；读满了（在大量传输）
//! 或者写端要等，才分配 [`START`]，之后一次读满就翻倍，到 `limits.relay-buffer` 为止。[`IDLE_SHRINK`] 里
//! 一次都没读到数据就整个还掉，记住长到过多大，下次一读满直接回到那么大。内存跟着正在传输的连接数走，
//! 不跟着总连接数走：空闲的连接不占转发缓冲，一阵突发之后两端都静默的连接一秒后也还掉。
//!
//! 缓冲越大，每 GB 的读写系统调用越少。回环上实测（docs/design/README.md 的 `relay-buffer`）：
//! 直连 32→64→128→256 KiB 每 GB 的 CPU 0.23→0.18→0.15→0.13 秒（桌面默认 64 KiB：按 2.5 Gbit/s 的出口，更大的只在回环上有用）。读端一次只交出一部分时（TLS 一次一条
//! 16 KiB 的记录）接着读满再写（[`Direction::fill_more`]），所以 TLS 也跟着受益。

use std::future::Future;
use std::io;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 每个方向第一次分配的缓冲（和 tokio 的默认值一样）。也是 `limits.relay-buffer` 的下限。
pub const START: usize = 8 * 1024;
/// 一次读到这么多以上才试着接着读（[`Direction::fill_more`]）：交互式的小消息读完就写，
/// 多读一次必然落空，白白多一次系统调用、拉高往返延迟。
const FILL_MIN: usize = 4096;
/// 没有缓冲时先读进栈上这么大的缓冲。和 [`FILL_MIN`] 一样大：读满了正好分配缓冲接着读。
const SMALL: usize = FILL_MIN;
/// 缓冲多久没读到数据就整个还掉。不能一读空就还：多条流抢 CPU 时每条流都常常读空一下，
/// 马上还的话大缓冲反复释放、重新分配（新分配的内存还要缺页），实测 8 流吞吐掉 16–23%、每 GB 的 CPU 多 35–49%。
/// 也不能数"连续读空几次"：一阵突发之后两端都静默时只会读空一次，之后没人来 poll，缓冲就一直留着。
const IDLE_SHRINK: std::time::Duration = std::time::Duration::from_secs(1);
/// 接着读连续落空时，最多隔多少次读才再试（2、4……64 次，指数退避）。
const MAX_FILL_BACKOFF: u32 = 6;
/// 一个方向读完了（对端关了写方向）以后，连续多久两个方向都没有一个字节的进展就结束整个连接。
/// 半关闭本身是正常的（发完请求关写方向、等回复），可对端已经走了、本地客户端又不关也不写时，
/// 这条连接会一直占着名额（keepalive 只能发现对端不在了，发现不了不说话）。
///
/// 60 秒照的是 Linux 连接跟踪（很多路由器的 NAT 就是它）对同一种状态的默认时限：一端的 FIN 被确认以后
/// 是 CLOSE_WAIT，`nf_conntrack_tcp_timeout_close_wait` 默认 60 秒，每过一个包重新计时。经过这样的 NAT，
/// 半关闭以后沉默更久的连接本来就可能断。RFC 5382 把半关闭仍算作建立着的连接，要 NAT 空闲两小时以上才能丢；
/// 这里照常见 NAT 的实际做法取短的：名额有限（iOS 默认 192 条），占着不用的要早点还回来。
/// 代价是半关闭以后一分钟以上一个字节都没有的用法会被切断，比如发完请求就关写方向、服务端很久才回
/// （`nc -N` 接慢服务），stdin 结束就关写方向、再等输出的远程命令。切断时客户端还在等数据的话，入站用 RST 关
/// （[`HalfClosedIdle::to_a_done`]，tunnel 的 `needs_reset`），客户端看到连接被重置，不会把截断的回复当成完整的。
///
/// 按周期检查，不在每次读写时取时间：从最后一次进展算，实际在 60 到 120 秒之间结束。不做成配置项：
/// 目前没有要单独调它的场景。
const HALF_CLOSE_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// 双向转发 `a` 和 `b`，每个方向的缓冲最大 `max` 字节（不小于 [`START`]）。返回两个方向各转发了多少字节。
/// 半关闭以后空闲太久时返回 `TimedOut`，里面是 [`HalfClosedIdle`]（说了发给 `a` 的方向完成了没有）。
/// 别的错误，发给 `a` 的方向还没完成时包在 [`Cut`] 里（`ErrorKind` 不变）。
///
/// `stop` 完成时马上以它的错误结束，同样区分要不要包 [`Cut`]。
pub async fn copy_bidirectional<A, B>(
    a: &mut A,
    b: &mut B,
    max: usize,
    stop: impl Future<Output = io::Error>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut both = Both::new(max);
    let mut stop = std::pin::pin!(stop);
    std::future::poll_fn(|cx| match stop.as_mut().poll(cx) {
        Poll::Ready(e) => Poll::Ready(Err(both.cut(e))),
        Poll::Pending => both.poll(cx, a, b),
    })
    .await
}

/// 两个方向。每次轮流先 poll 哪个：两个方向共用任务的协作式预算，总先 poll 同一个的话，
/// 它一直有数据时会把预算用光，另一个方向（比如大量上传时反向的小消息）一直轮不到。
struct Both {
    a_to_b: Direction,
    b_to_a: Direction,
    flip: bool,
    /// 一个方向读完以后挂上的计时器（见 [`HALF_CLOSE_IDLE`]），和挂上时两个方向的进度。
    half_closed: Option<(Pin<Box<tokio::time::Sleep>>, u64)>,
}

impl Both {
    fn new(max: usize) -> Self {
        Both {
            a_to_b: Direction::new(max),
            b_to_a: Direction::new(max),
            flip: false,
            half_closed: None,
        }
    }

    fn poll<A, B>(
        &mut self,
        cx: &mut Context<'_>,
        a: &mut A,
        b: &mut B,
    ) -> Poll<io::Result<(u64, u64)>>
    where
        A: AsyncRead + AsyncWrite + Unpin + ?Sized,
        B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        let result = ready!(self.poll_both(cx, a, b));
        Poll::Ready(result.map_err(|e| self.cut(e)))
    }

    /// 发给 a 的方向还没完成时把 `e` 包在 [`Cut`] 里。
    fn cut(&self, e: io::Error) -> io::Error {
        if self.b_to_a.state == State::Done || HalfClosedIdle::of(&e).is_some() {
            return e;
        }
        Cut::wrap(e)
    }

    fn poll_both<A, B>(
        &mut self,
        cx: &mut Context<'_>,
        a: &mut A,
        b: &mut B,
    ) -> Poll<io::Result<(u64, u64)>>
    where
        A: AsyncRead + AsyncWrite + Unpin + ?Sized,
        B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        self.flip = !self.flip;
        let (a_to_b, b_to_a) = if self.flip {
            let x = self.a_to_b.poll(cx, a, b)?;
            (x, self.b_to_a.poll(cx, b, a)?)
        } else {
            let y = self.b_to_a.poll(cx, b, a)?;
            (self.a_to_b.poll(cx, a, b)?, y)
        };
        if let (Poll::Ready(a_to_b), Poll::Ready(b_to_a)) = (a_to_b, b_to_a) {
            return Poll::Ready(Ok((a_to_b, b_to_a)));
        }
        if self.a_to_b.read_done || self.b_to_a.read_done {
            ready!(self.poll_half_closed(cx));
            let idle = HalfClosedIdle {
                to_a_done: self.b_to_a.state == State::Done,
            };
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, idle)));
        }
        Poll::Pending
    }

    /// 一个方向读完以后调：挂上（或者看一下）[`HALF_CLOSE_IDLE`] 的计时器。到点时期间两个方向都没有进展
    /// 就返回 Ready（该结束了）；有进展就再等一个周期。计时器到点会唤醒任务。
    fn poll_half_closed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let progress = self.a_to_b.progress() + self.b_to_a.progress();
        loop {
            let Some((timer, at_arm)) = &mut self.half_closed else {
                let timer = Box::pin(tokio::time::sleep(HALF_CLOSE_IDLE));
                self.half_closed = Some((timer, progress));
                continue;
            };
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            if progress == *at_arm {
                return Poll::Ready(());
            }
            *at_arm = progress;
            timer
                .as_mut()
                .reset(tokio::time::Instant::now() + HALF_CLOSE_IDLE);
        }
    }
}

/// 半关闭以后两个方向都太久没有进展，转发结束（见 [`HALF_CLOSE_IDLE`]）。
/// [`copy_bidirectional`] 返回的 `TimedOut` 错误里带着它，[`HalfClosedIdle::of`] 取出来。
#[derive(Debug)]
pub struct HalfClosedIdle {
    /// b 到 a 的方向完成了：b 的数据都写给了 a，a 的写方向也关了。没完成时 a 还在等数据
    /// （或者还有没交给它的），结束时得让它知道是被切断的，不是对方正常结束。
    pub to_a_done: bool,
}

impl HalfClosedIdle {
    /// `e` 是半关闭空闲结束的话取出来。
    pub fn of(e: &io::Error) -> Option<&HalfClosedIdle> {
        e.get_ref()?.downcast_ref()
    }
}

impl std::fmt::Display for HalfClosedIdle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("一个方向结束后，两个方向都太久没有数据")
    }
}

impl std::error::Error for HalfClosedIdle {}

/// 转发出错时，发给 a 的方向还没完成：a 拿到的数据是被切断的，要让它知道，不能当成对方正常结束。
/// 里面是原来的错误。[`copy_bidirectional`] 返回的错误里带着它，[`Cut::of`] 取出来。
#[derive(Debug)]
pub struct Cut(io::Error);

impl Cut {
    /// a 还什么都没收到就结束的（转发没开始），也用它说明是被切断的。
    pub fn wrap(e: io::Error) -> io::Error {
        io::Error::new(e.kind(), Cut(e))
    }

    /// `e` 是转发到一半出的错的话，取出原来的错误。
    pub fn of(e: &io::Error) -> Option<&io::Error> {
        e.get_ref()?.downcast_ref().map(|Cut(e)| e)
    }
}

impl std::fmt::Display for Cut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Cut {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// 一个方向：读 → 写完 → 再读；读到 EOF 后 flush、shutdown 写端。
struct Direction {
    /// 转发缓冲。空的（没分配）时读进栈上的小缓冲（见 [`SMALL`]）。
    buf: Vec<u8>,
    max: usize,
    /// `buf[pos..cap]` 是读到了还没写出去的。
    pos: usize,
    cap: usize,
    amt: u64,
    read_done: bool,
    /// 写过还没 flush（读要等的时候先 flush，免得数据卡在写端的缓冲里）。
    need_flush: bool,
    /// 空闲时还掉之前长到过多大：下次一读满直接回到这么大。
    peak: usize,
    /// 读到过几次数据（[`IDLE_SHRINK`] 的计时器到点时看期间有没有读到过，不用每次读都取时间）。
    reads: u64,
    /// 有缓冲、读到要等时挂上的计时器（见 [`IDLE_SHRINK`]），和挂上时的 `reads`。
    idle_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    reads_at_arm: u64,
    /// 读出的错：已经读到的先写出去、flush 掉，再报（见 [`poll_copy`](Self::poll_copy)）。
    deferred: Option<io::Error>,
    /// 上一次读满了缓冲：这次的数据写完后换成大一倍的。
    grow: bool,
    /// 接着读连续落空了几次，和还要跳过几次读才再试（见 [`MAX_FILL_BACKOFF`]）。
    fill_misses: u32,
    fill_skip: u32,
    state: State,
}

#[derive(PartialEq)]
enum State {
    Copying,
    ShuttingDown,
    Done,
}

impl Direction {
    fn new(max: usize) -> Self {
        Direction {
            buf: Vec::new(),
            max: max.max(START),
            pos: 0,
            cap: 0,
            amt: 0,
            read_done: false,
            need_flush: false,
            peak: START,
            reads: 0,
            idle_timer: None,
            reads_at_arm: 0,
            deferred: None,
            grow: false,
            fill_misses: 0,
            fill_skip: 0,
            state: State::Copying,
        }
    }

    /// 这个方向的进度：读到过几次数据加上写出去的字节，只增不减（半关闭的空闲计时看它变没变）。
    fn progress(&self) -> u64 {
        self.reads + self.amt
    }

    fn poll<R, W>(&mut self, cx: &mut Context<'_>, r: &mut R, w: &mut W) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        loop {
            match self.state {
                State::Copying => {
                    ready!(self.poll_copy(cx, r, w))?;
                    self.state = State::ShuttingDown;
                    // 读完了，缓冲和它的空闲计时器都不再要（计时器留着会到点白唤醒一次）
                    self.buf = Vec::new();
                    self.idle_timer = None;
                }
                State::ShuttingDown => {
                    ready!(Pin::new(&mut *w).poll_shutdown(cx))?;
                    self.state = State::Done;
                }
                State::Done => return Poll::Ready(Ok(self.amt)),
            }
        }
    }

    /// 读到数据后，缓冲还有空位就接着读（不等）：读端一次只交出一部分时（TLS 一次最多一条 16 KiB 的记录）
    /// 攒满了再写，少一半写的系统调用。读端要等了就先写已有的；读到 EOF 记下来，写完再结束。
    ///
    /// 读端是普通 socket 时，一次读通常已经拿走了所有到了的数据，多读一次会落空：连续落空就隔几次读再试
    /// （指数退避），一读到就恢复每次都试。
    ///
    /// 出错时已经读到的照样写出去，错误留到下一次读（[`deferred`](Self::deferred)）。
    fn fill_more<R>(&mut self, cx: &mut Context<'_>, r: &mut R)
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let before = self.cap;
        if let Err(e) = self.fill(cx, r) {
            self.deferred = Some(e);
        }
        if self.cap > before || self.read_done || self.deferred.is_some() {
            self.fill_misses = 0;
        } else {
            self.fill_misses = (self.fill_misses + 1).min(MAX_FILL_BACKOFF);
            self.fill_skip = (1 << self.fill_misses) - 1;
        }
    }

    fn fill<R>(&mut self, cx: &mut Context<'_>, r: &mut R) -> io::Result<()>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        while self.cap < self.buf.len() {
            let mut buf = ReadBuf::new(&mut self.buf[self.cap..]);
            match Pin::new(&mut *r).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len();
                    if n == 0 {
                        self.read_done = true;
                        break;
                    }
                    self.cap += n;
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => break,
            }
        }
        Ok(())
    }

    /// 读到要等时调：有缓冲就挂上（或者看一下）[`IDLE_SHRINK`] 的计时器。到点时期间一次都没读到数据，
    /// 缓冲整个还掉（记住长到过多大），之后先读进栈上的小缓冲；读到过就再等一个周期。
    /// 计时器到点会唤醒任务，不需要别的事件。
    fn poll_idle_shrink(&mut self, cx: &mut Context<'_>) {
        if self.buf.is_empty() {
            self.idle_timer = None;
            return;
        }
        loop {
            let Some(timer) = &mut self.idle_timer else {
                self.idle_timer = Some(Box::pin(tokio::time::sleep(IDLE_SHRINK)));
                self.reads_at_arm = self.reads;
                continue;
            };
            if timer.as_mut().poll(cx).is_pending() {
                return;
            }
            if self.reads == self.reads_at_arm {
                self.peak = self.peak.max(self.buf.len());
                self.buf = Vec::new();
                self.idle_timer = None;
                return;
            }
            timer
                .as_mut()
                .reset(tokio::time::Instant::now() + IDLE_SHRINK);
            self.reads_at_arm = self.reads;
        }
    }

    /// 读进缓冲。读到 EOF 记下来；读到数据交给 [`after_read`](Self::after_read)；出错留到
    /// [`deferred`](Self::deferred)。
    fn poll_read_buf<R>(&mut self, cx: &mut Context<'_>, r: &mut R) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let mut buf = ReadBuf::new(&mut self.buf);
        if let Err(e) = ready!(Pin::new(&mut *r).poll_read(cx, &mut buf)) {
            self.deferred = Some(e);
            return Poll::Ready(Ok(()));
        }
        let n = buf.filled().len();
        if n == 0 {
            self.read_done = true;
        } else {
            self.cap = n;
            self.reads += 1;
            self.after_read(cx, r);
        }
        Poll::Ready(Ok(()))
    }

    /// 没有缓冲时的读：读进栈上的小缓冲（见 [`SMALL`]）。没读满就直接写出去，写完了这个方向还是不占缓冲；
    /// 读满了（多半还有）或者写端要等，才分配缓冲，把还没写出去的搬进去，之后照常转发（读满的接着读）。
    /// 读出错留到 [`deferred`](Self::deferred)；返回的错误是写出的错。
    fn poll_read_small<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        r: &mut R,
        w: &mut W,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        let mut small = [MaybeUninit::uninit(); SMALL];
        let mut buf = ReadBuf::uninit(&mut small);
        if let Err(e) = ready!(Pin::new(&mut *r).poll_read(cx, &mut buf)) {
            self.deferred = Some(e);
            return Poll::Ready(Ok(()));
        }
        let data = buf.filled();
        if data.is_empty() {
            self.read_done = true;
            return Poll::Ready(Ok(()));
        }
        self.reads += 1;
        let full = data.len() == SMALL;
        let mut written = 0;
        while !full && written < data.len() {
            match Pin::new(&mut *w).poll_write(cx, &data[written..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(write_zero())),
                Poll::Ready(Ok(n)) => {
                    written += n;
                    self.amt += n as u64;
                    self.need_flush = true;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if written == data.len() {
            return Poll::Ready(Ok(()));
        }
        let rest = &data[written..];
        self.buf = vec![0; START];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.cap = rest.len();
        if full {
            self.after_read(cx, r);
        }
        Poll::Ready(Ok(()))
    }

    /// 读到 `cap` 字节以后：读得不少（至少 [`FILL_MIN`]）又没读满就接着读（隔几次再试见 [`MAX_FILL_BACKOFF`]）；
    /// 读满了，下一次换大一倍的缓冲（这次的数据写完、换缓冲时才换，见 [`poll_copy`](Self::poll_copy)）。
    fn after_read<R>(&mut self, cx: &mut Context<'_>, r: &mut R)
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        if self.cap >= FILL_MIN && self.cap < self.buf.len() {
            if self.fill_skip > 0 {
                self.fill_skip -= 1;
            } else {
                self.fill_more(cx, r);
            }
        }
        if self.cap == self.buf.len() && self.buf.len() < self.max {
            self.grow = true;
        }
    }

    /// 转发到读端 EOF、写端 flush 完。
    ///
    /// 读出错（比如客户端发完最后一段马上 RST）时，读到的写完、写端 flush 了才报错：写端可能还攒着没发
    /// （ws 没封口的帧），报错以后写端被 drop，不 flush 的话最后一段就丢了。flush 要等就等，错误留着；
    /// flush 自己出错不管，报读的错。
    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        r: &mut R,
        w: &mut W,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        loop {
            if self.pos == self.cap && !self.read_done {
                if let Some(e) = self.deferred.take() {
                    if self.need_flush {
                        if Pin::new(&mut *w).poll_flush(cx).is_pending() {
                            self.deferred = Some(e);
                            return Poll::Pending;
                        }
                        self.need_flush = false;
                    }
                    return Poll::Ready(Err(e));
                }
                self.pos = 0;
                self.cap = 0;
                // 协作式让出（同 tokio 的 copy）：两端一直就绪时也不霸占线程
                let coop = ready!(tokio::task::coop::poll_proceed(cx));
                let read = if self.buf.is_empty() {
                    self.poll_read_small(cx, r, w)
                } else {
                    self.poll_read_buf(cx, r)
                };
                if read.is_ready() {
                    coop.made_progress();
                }
                if let Poll::Ready(result) = read {
                    result?;
                } else {
                    // 没数据可读：缓冲空闲够久才还（见 IDLE_SHRINK）
                    self.poll_idle_shrink(cx);
                    if self.need_flush {
                        ready!(Pin::new(&mut *w).poll_flush(cx))?;
                        self.need_flush = false;
                    }
                    return Poll::Pending;
                }
            }
            while self.pos < self.cap {
                let n = ready!(Pin::new(&mut *w).poll_write(cx, &self.buf[self.pos..self.cap]))?;
                if n == 0 {
                    return Poll::Ready(Err(write_zero()));
                }
                self.pos += n;
                self.amt += n as u64;
                self.need_flush = true;
            }
            if self.grow {
                self.grow = false;
                // 空闲前长到过更大的，直接回到那么大（大量传输时偶尔读空一下，不用再一级级翻倍）
                let next = (self.buf.len() * 2).max(self.peak).min(self.max);
                self.buf = vec![0; next];
            }
            if self.read_done {
                ready!(Pin::new(&mut *w).poll_flush(cx))?;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

fn write_zero() -> io::Error {
    io::Error::new(io::ErrorKind::WriteZero, "写端不再接收数据")
}

#[cfg(test)]
mod tests;
