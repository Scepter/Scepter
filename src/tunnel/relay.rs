//! TCP 连接的双向转发，语义同 `tokio::io::copy_bidirectional`：一个方向读到 EOF 时 shutdown 另一端的写方向，
//! 另一个方向接着转发，两个方向都结束才返回；任一方向出错马上返回。
//!
//! 和 tokio 的不同在缓冲大小：tokio 每个方向固定 8 KiB，连接活多久占多久。这里每个方向从 [`START`] 起步，
//! 一次读满了（在大量传输）就翻倍，到 `limits.relay-buffer` 为止；连续 [`SHRINK_AFTER`] 次读的时候没数据可读
//! （空闲、交互式），缩回 [`START`]。内存跟着正在大量传输的连接数走，不跟着总连接数走。
//!
//! 缓冲越大，每 GB 的读写系统调用越少。回环上实测（docs/design/README.md 的 `relay-buffer`）：
//! 直连 32→64→128→256 KiB 每 GB 的 CPU 0.23→0.18→0.15→0.13 秒。读端一次只交出一部分时（TLS 一次一条
//! 16 KiB 的记录）接着读满再写（[`Direction::fill_more`]），所以 TLS 也跟着受益。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 每个方向一开始的缓冲（和 tokio 的默认值一样）。也是 `limits.relay-buffer` 的下限。
pub const START: usize = 8 * 1024;
/// 一次读到这么多以上才试着接着读（[`Direction::fill_more`]）：交互式的小消息读完就写，
/// 多读一次必然落空，白白多一次系统调用、拉高往返延迟。
const FILL_MIN: usize = 4096;
/// 接着读连续落空时，最多隔多少次读才再试（2、4……64 次，指数退避）。
const MAX_FILL_BACKOFF: u32 = 6;
/// 连续这么多次读的时候没数据可读，缓冲缩回 [`START`]。不在一次等待后马上缩：大量传输时也会偶尔读空一下，
/// 马上缩的话缓冲会在两个大小之间来回分配。
const SHRINK_AFTER: u32 = 4;

/// 双向转发 `a` 和 `b`，每个方向的缓冲最大 `max` 字节（不小于 [`START`]）。返回两个方向各转发了多少字节。
pub async fn copy_bidirectional<A, B>(a: &mut A, b: &mut B, max: usize) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut a_to_b = Direction::new(max);
    let mut b_to_a = Direction::new(max);
    std::future::poll_fn(|cx| {
        let a_to_b = a_to_b.poll(cx, a, b)?;
        let b_to_a = b_to_a.poll(cx, b, a)?;
        let a_to_b = ready!(a_to_b);
        let b_to_a = ready!(b_to_a);
        Poll::Ready(Ok((a_to_b, b_to_a)))
    })
    .await
}

/// 一个方向：读 → 写完 → 再读；读到 EOF 后 flush、shutdown 写端。
struct Direction {
    buf: Vec<u8>,
    max: usize,
    /// `buf[pos..cap]` 是读到了还没写出去的。
    pos: usize,
    cap: usize,
    amt: u64,
    read_done: bool,
    /// 写过还没 flush（读要等的时候先 flush，免得数据卡在写端的缓冲里）。
    need_flush: bool,
    /// 连续几次读的时候没数据可读。
    idle_reads: u32,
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
            buf: vec![0; START],
            max: max.max(START),
            pos: 0,
            cap: 0,
            amt: 0,
            read_done: false,
            need_flush: false,
            idle_reads: 0,
            grow: false,
            fill_misses: 0,
            fill_skip: 0,
            state: State::Copying,
        }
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
                    // 读完了，缓冲不再要
                    self.buf = Vec::new();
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
    fn fill_more<R>(&mut self, cx: &mut Context<'_>, r: &mut R) -> io::Result<()>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let before = self.cap;
        let result = self.fill(cx, r);
        if self.cap > before || self.read_done {
            self.fill_misses = 0;
        } else {
            self.fill_misses = (self.fill_misses + 1).min(MAX_FILL_BACKOFF);
            self.fill_skip = (1 << self.fill_misses) - 1;
        }
        result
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

    /// 转发到读端 EOF、写端 flush 完。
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
                self.pos = 0;
                self.cap = 0;
                // 协作式让出（同 tokio 的 copy）：两端一直就绪时也不霸占线程
                let coop = ready!(tokio::task::coop::poll_proceed(cx));
                let mut buf = ReadBuf::new(&mut self.buf);
                let read = Pin::new(&mut *r).poll_read(cx, &mut buf);
                if read.is_ready() {
                    coop.made_progress();
                }
                match read {
                    Poll::Ready(Ok(())) => {
                        let n = buf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.cap = n;
                            self.idle_reads = 0;
                            if n >= FILL_MIN && n < self.buf.len() {
                                if self.fill_skip > 0 {
                                    self.fill_skip -= 1;
                                } else {
                                    self.fill_more(cx, r)?;
                                }
                            }
                            // 读满了：下一次用大一倍的（这次的数据写完、换缓冲时才换，见下面）
                            if self.cap == self.buf.len() && self.buf.len() < self.max {
                                self.grow = true;
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        self.idle_reads = self.idle_reads.saturating_add(1);
                        if self.idle_reads >= SHRINK_AFTER && self.buf.len() > START {
                            self.buf = vec![0; START];
                        }
                        if self.need_flush {
                            ready!(Pin::new(&mut *w).poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
            }
            while self.pos < self.cap {
                let n = ready!(Pin::new(&mut *w).poll_write(cx, &self.buf[self.pos..self.cap]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "写端不再接收数据",
                    )));
                }
                self.pos += n;
                self.amt += n as u64;
                self.need_flush = true;
            }
            if self.grow {
                self.grow = false;
                self.buf = vec![0; (self.buf.len() * 2).min(self.max)];
            }
            if self.read_done {
                ready!(Pin::new(&mut *w).poll_flush(cx))?;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;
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

    /// 一直读满就翻倍到上限；连续几次没数据可读缩回起步的大小，一次不缩。
    #[test]
    fn grows_and_shrinks() {
        let mut cx = Context::from_waker(Waker::noop());
        let mut dir = Direction::new(64 << 10);
        // 8K、16K、32K 各读满一次后到 64K
        let mut source = Source { full: 5 };
        assert!(dir.poll(&mut cx, &mut source, &mut Sink).is_pending());
        assert_eq!(dir.buf.len(), 64 << 10);
        assert_eq!(dir.amt, (8 + 16 + 32 + 64 + 64) << 10);
        // 第一次 poll 最后读空了一次，再空 SHRINK_AFTER - 2 次还不缩，下一次缩
        for _ in 2..SHRINK_AFTER {
            assert!(dir.poll(&mut cx, &mut source, &mut Sink).is_pending());
            assert_eq!(dir.buf.len(), 64 << 10, "没数据可读的次数还不够，不缩");
        }
        assert!(dir.poll(&mut cx, &mut source, &mut Sink).is_pending());
        assert_eq!(dir.buf.len(), START);
        // 读到数据就重新计数
        source.full = 1;
        assert!(dir.poll(&mut cx, &mut source, &mut Sink).is_pending());
        assert_eq!(dir.idle_reads, 1);
    }
}
