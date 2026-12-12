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
pub async fn copy_bidirectional<A, B>(a: &mut A, b: &mut B, max: usize) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut both = Both::new(max);
    std::future::poll_fn(|cx| both.poll(cx, a, b)).await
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
mod tests {
    use super::*;
    use std::task::Waker;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 一边关了写方向，另一个方向照常转发；两个方向都结束才返回，返回各自的字节数。
    #[tokio::test]
    async fn half_close_and_counts() {
        let (mut client, mut client_end) = tokio::io::duplex(64);
        let (mut remote_end, mut remote) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional(&mut client_end, &mut remote_end, 32 << 10).await
        });
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        remote.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        remote.write_all(b"world!").await.unwrap();
        remote.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"world!");
        assert_eq!(relay.await.unwrap().unwrap(), (5, 6));
    }

    /// 缓冲变大前后数据都不乱。
    #[tokio::test]
    async fn large_transfer_intact() {
        let (mut client, mut client_end) = tokio::io::duplex(256 << 10);
        let (mut remote_end, mut remote) = tokio::io::duplex(256 << 10);
        tokio::spawn(async move {
            let _ = copy_bidirectional(&mut client_end, &mut remote_end, 64 << 10).await;
        });
        let data: Vec<u8> = (0..4 << 20).map(|i: u32| (i * 7 + i / 251) as u8).collect();
        let sent = data.clone();
        tokio::spawn(async move {
            client.write_all(&sent).await.unwrap();
            client.shutdown().await.unwrap();
            // 留着读的一端，免得另一个方向的 shutdown 写失败
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
        });
        let mut got = Vec::new();
        remote.read_to_end(&mut got).await.unwrap();
        assert!(got == data, "数据不一致");
    }

    /// 一个方向读完以后，两个方向连续 HALF_CLOSE_IDLE 都没有进展就结束（HalfClosedIdle）；期间有进展就再等一个周期。
    /// 两个方向都开着时空闲多久都不结束。
    #[tokio::test(start_paused = true)]
    async fn half_closed_idle_ends() {
        let (mut client, mut client_end) = tokio::io::duplex(64);
        let (mut remote_end, mut remote) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional(&mut client_end, &mut remote_end, START).await
        });
        tokio::time::sleep(HALF_CLOSE_IDLE * 3).await;
        assert!(!relay.is_finished(), "两个方向都开着，不结束");
        // 远端关了写方向；本地客户端读到了 EOF，但不关也不写
        remote.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        let start = tokio::time::Instant::now();
        // 快到点时客户端发了点东西：到点时看到有进展，再等一个周期
        tokio::time::sleep(HALF_CLOSE_IDLE - Duration::from_secs(1)).await;
        client.write_all(b"x").await.unwrap();
        remote.read_exact(&mut [0u8; 1]).await.unwrap();
        let e = relay.await.unwrap().unwrap_err();
        let idle = HalfClosedIdle::of(&e).expect("半关闭空闲结束");
        assert!(idle.to_a_done, "远端的数据和 EOF 都交给了客户端");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), HALF_CLOSE_IDLE * 2);
    }

    /// 反过来：客户端发完关了写方向、在等回复，远端一直不说话。到点结束时说明发给客户端的方向没完成
    /// （调用方据此让客户端知道连接是被切断的）。
    #[tokio::test(start_paused = true)]
    async fn half_closed_idle_while_client_waits() {
        let (mut client, mut client_end) = tokio::io::duplex(64);
        let (mut remote_end, mut remote) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional(&mut client_end, &mut remote_end, START).await
        });
        client.write_all(b"req").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        remote.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"req");
        let e = relay.await.unwrap().unwrap_err();
        let idle = HalfClosedIdle::of(&e).expect("半关闭空闲结束");
        assert!(!idle.to_a_done, "客户端还在等回复");
    }

    /// 按顺序读满给的缓冲 `full` 次，之后一直返回 Pending（没数据可读）。
    struct Source {
        full: u32,
    }

    impl AsyncRead for Source {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.full == 0 {
                return Poll::Pending;
            }
            self.full -= 1;
            let n = buf.remaining();
            buf.put_slice(&vec![1; n]);
            Poll::Ready(Ok(()))
        }
    }

    struct Sink;

    impl AsyncWrite for Sink {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 每次只交出 4 KiB、一直就绪的读端：攒满缓冲再写，一次写 8 KiB 而不是两次 4 KiB。
    struct Trickle;

    impl AsyncRead for Trickle {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = buf.remaining().min(FILL_MIN);
            buf.put_slice(&vec![2; n]);
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Default)]
    struct Writes(Vec<usize>);

    impl AsyncWrite for Writes {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn fills_before_writing() {
        let mut dir = Direction::new(START);
        let mut writes = Writes::default();
        // 两端一直就绪：靠协作式预算让出，poll 一次就够看
        let _ = std::future::poll_fn(|cx| {
            let _ = dir.poll(cx, &mut Trickle, &mut writes);
            Poll::Ready(())
        })
        .await;
        assert!(!writes.0.is_empty());
        assert!(writes.0.iter().all(|&n| n == START), "{:?}", writes.0);
    }

    /// 一直读满就翻倍到上限；读空了先留着，空闲满 IDLE_SHRINK 才整个还掉（期间读到过就不还），
    /// 下次一读满直接回到长到过的大小。
    #[tokio::test(start_paused = true)]
    async fn grows_shrinks_and_regrows() {
        let poll = |dir: &mut Direction, source: &mut Source| {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(dir.poll(&mut cx, source, &mut Sink).is_pending());
        };
        let mut dir = Direction::new(64 << 10);
        // 栈上的 4K 读满了，分配 8K 接着读满；16K、32K 各读满一次后到 64K，再读满一次，然后没数据可读
        let mut source = Source { full: 6 };
        poll(&mut dir, &mut source);
        assert_eq!(dir.amt, (8 + 16 + 32 + 64 + 64) << 10);
        assert_eq!(dir.buf.len(), 64 << 10, "读空一下不还");
        // 快到点时又读到一次：重新计时
        tokio::time::advance(IDLE_SHRINK - Duration::from_millis(100)).await;
        source.full = 1;
        poll(&mut dir, &mut source);
        tokio::time::advance(Duration::from_millis(200)).await;
        poll(&mut dir, &mut source);
        assert_eq!(dir.buf.len(), 64 << 10, "期间读到过，不还");
        tokio::time::advance(IDLE_SHRINK).await;
        poll(&mut dir, &mut source);
        assert_eq!(dir.buf.capacity(), 0, "空闲够久就整个还掉");
        assert!(dir.idle_timer.is_none());
        // 又有数据：栈上的读满了，起步的缓冲再读满一次就回到 64K
        let before = dir.amt;
        source.full = 3;
        poll(&mut dir, &mut source);
        assert_eq!(dir.amt - before, (8 + 64) << 10);
    }

    /// 按顺序交出给的几段，之后一直 Pending（没数据可读）。
    struct Chunks(std::collections::VecDeque<Vec<u8>>);

    impl AsyncRead for Chunks {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.0.pop_front() {
                Some(chunk) => {
                    buf.put_slice(&chunk);
                    Poll::Ready(Ok(()))
                }
                None => Poll::Pending,
            }
        }
    }

    /// 记下写出去的字节；`blocked` 时写不动（Pending）。
    #[derive(Default)]
    struct Gate {
        got: Vec<u8>,
        blocked: bool,
    }

    impl AsyncWrite for Gate {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.blocked {
                return Poll::Pending;
            }
            self.got.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 没读到过数据的方向不分配缓冲；读到的小消息写端收得下时直接写出去，也不分配。
    #[tokio::test]
    async fn small_messages_need_no_buffer() {
        let mut cx = Context::from_waker(Waker::noop());
        let mut dir = Direction::new(64 << 10);
        let mut gate = Gate::default();
        assert!(
            dir.poll(&mut cx, &mut Source { full: 0 }, &mut gate)
                .is_pending()
        );
        assert_eq!(dir.buf.capacity(), 0);
        let mut reader = Chunks([b"hello".to_vec(), vec![7; SMALL - 1]].into());
        assert!(dir.poll(&mut cx, &mut reader, &mut gate).is_pending());
        assert_eq!(dir.buf.capacity(), 0, "小消息不用分配缓冲");
        assert_eq!(gate.got.len(), 5 + SMALL - 1);
        assert_eq!(dir.amt, gate.got.len() as u64);
        assert!(dir.idle_timer.is_none());
    }

    /// 写端要等：读到的小消息搬进缓冲留着，写端好了照样按顺序写出去。
    #[tokio::test]
    async fn blocked_writer_keeps_small_message() {
        let mut cx = Context::from_waker(Waker::noop());
        let mut dir = Direction::new(64 << 10);
        let mut gate = Gate {
            blocked: true,
            ..Default::default()
        };
        let mut reader = Chunks([b"abc".to_vec(), b"def".to_vec()].into());
        assert!(dir.poll(&mut cx, &mut reader, &mut gate).is_pending());
        assert_eq!(dir.buf.len(), START);
        gate.blocked = false;
        assert!(dir.poll(&mut cx, &mut reader, &mut gate).is_pending());
        assert_eq!(gate.got, b"abcdef");
    }

    /// 方向结束时缓冲和它的空闲计时器一起丢掉（计时器留着会到点白唤醒一次任务）。
    #[tokio::test(start_paused = true)]
    async fn finished_direction_drops_its_timer() {
        struct ThenEof(Source, bool);
        impl AsyncRead for ThenEof {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.1 {
                    return Poll::Ready(Ok(()));
                }
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut dir = Direction::new(64 << 10);
        let mut reader = ThenEof(Source { full: 2 }, false);
        assert!(dir.poll(&mut cx, &mut reader, &mut Sink).is_pending());
        assert!(dir.idle_timer.is_some(), "有缓冲、读到要等时挂上计时器");
        reader.1 = true;
        assert!(dir.poll(&mut cx, &mut reader, &mut Sink).is_ready());
        assert!(dir.idle_timer.is_none() && dir.buf.capacity() == 0);
    }

    /// 读到 4 KiB 后接着读出错：读到的先写出去，再报错。
    #[tokio::test]
    async fn fill_error_keeps_prefix() {
        struct ThenFail(bool);
        impl AsyncRead for ThenFail {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.0 {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
                self.0 = true;
                buf.put_slice(&[3; FILL_MIN]);
                Poll::Ready(Ok(()))
            }
        }
        let mut dir = Direction::new(START);
        let mut writes = Writes::default();
        let e = std::future::poll_fn(|cx| dir.poll(cx, &mut ThenFail(false), &mut writes))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(writes.0, vec![FILL_MIN]);
    }

    /// 按顺序：`Some(段)` 交出这一段，`None` 这次要等（Pending）；都交完了读出错（连接被重置）。
    /// 写都收下（丢掉）。
    struct ThenReset(std::collections::VecDeque<Option<Vec<u8>>>);

    impl AsyncRead for ThenReset {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.0.pop_front() {
                Some(Some(chunk)) => {
                    buf.put_slice(&chunk);
                    Poll::Ready(Ok(()))
                }
                Some(None) => Poll::Pending,
                None => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            }
        }
    }

    impl AsyncWrite for ThenReset {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 写进来的先攒着，flush 时才算发出去（像 ws 没封口的帧）。
    #[derive(Default)]
    struct Held {
        held: Vec<u8>,
        sent: Vec<u8>,
    }

    impl AsyncWrite for Held {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.held.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = &mut *self;
            this.sent.append(&mut this.held);
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    /// 客户端发完最后一段马上 RST：读到的写出去、写端 flush 了才报读的错，攒在写端里的最后一段不丢。
    /// 三条路：栈上小缓冲读到的直接写出后读错；读满了接着读（fill_more）时出错；有缓冲以后的下一次读出错。
    #[tokio::test]
    async fn read_error_flushes_what_was_written() {
        for script in [
            vec![Some(vec![1; 100])],
            vec![Some(vec![2; SMALL]), Some(vec![3; 904])],
            vec![Some(vec![4; SMALL]), None],
        ] {
            let read: Vec<u8> = script.iter().flatten().flatten().copied().collect();
            let mut reader = ThenReset(script.into());
            let mut held = Held::default();
            let mut dir = Direction::new(START);
            let e = std::future::poll_fn(|cx| dir.poll(cx, &mut reader, &mut held))
                .await
                .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
            assert!(
                held.sent == read,
                "读到 {} 字节，发出去 {}",
                read.len(),
                held.sent.len()
            );
        }
    }

    /// 同上，远端是真的 ws（不满一帧的尾巴 flush 才封口发出），对面是独立实现的服务端：转发报错、ws 被 drop 以后，
    /// 服务端照样收全客户端 RST 前发的数据。
    #[tokio::test]
    async fn read_error_does_not_lose_ws_tail() {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        for script in [
            vec![Some(vec![1; 100])],
            vec![Some(vec![2; SMALL]), Some(vec![3; 904])],
        ] {
            let read: Vec<u8> = script.iter().flatten().flatten().copied().collect();
            let (near, far) = tokio::io::duplex(1 << 20);
            let server = tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(far).await.unwrap();
                let mut got = Vec::new();
                // 客户端不发 close 就断开：读到错误为止
                while let Some(Ok(message)) = ws.next().await {
                    if let Message::Binary(data) = message {
                        got.extend_from_slice(&data);
                    }
                }
                got
            });
            let request = crate::transport::ws::Request {
                path: "/".into(),
                host: "example.com".into(),
                headers: Vec::new(),
                early: None,
            };
            let mut ws = crate::transport::ws::connect(near, &request).await.unwrap();
            let mut client = ThenReset(script.into());
            let e = copy_bidirectional(&mut client, &mut ws, START)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
            drop(ws);
            let got = server.await.unwrap();
            assert!(
                got == read,
                "读到 {} 字节，服务端收到 {}",
                read.len(),
                got.len()
            );
        }
    }

    /// 读出错时写端的 flush 要等：错误留着，flush 完了才报。
    #[tokio::test]
    async fn read_error_waits_for_flush() {
        /// 第一次 flush 要等，之后照常。
        #[derive(Default)]
        struct SlowFlush(Held, bool);
        impl AsyncWrite for SlowFlush {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if !std::mem::replace(&mut self.1, true) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.poll_flush(cx)
            }
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut reader = ThenReset([Some(b"last".to_vec())].into());
        let mut writer = SlowFlush::default();
        let mut dir = Direction::new(START);
        assert!(dir.poll(&mut cx, &mut reader, &mut writer).is_pending());
        assert!(writer.0.sent.is_empty());
        let Poll::Ready(Err(e)) = dir.poll(&mut cx, &mut reader, &mut writer) else {
            panic!("flush 完了要报读的错");
        };
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(writer.0.sent, b"last");
    }

    /// 两端一直有数据：两个方向轮流先 poll，都能推进（不会一个方向把协作式预算用光、另一个一直轮不到）。
    #[tokio::test]
    async fn both_directions_progress() {
        struct Busy;
        impl AsyncRead for Busy {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let n = buf.remaining();
                buf.put_slice(&vec![4; n]);
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for Busy {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut both = Both::new(START);
        for _ in 0..4 {
            // 每次 poll 是新的一轮协作式预算（像任务被重新调度）
            let _ = std::future::poll_fn(|cx| {
                let _ = both.poll(cx, &mut Busy, &mut Busy);
                Poll::Ready(())
            })
            .await;
            tokio::task::yield_now().await;
        }
        assert!(both.a_to_b.amt > 0 && both.b_to_a.amt > 0);
    }
}
