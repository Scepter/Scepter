//! QUIC 流在应用这一侧的句柄（[`Stream`]），和它跟驱动（[`super::driver`]）共享的状态（[`Shared`]）。
//!
//! 每条流两个方向各一个有界队列，元素是 `Bytes` 块：
//! - 发送：应用写进来（在锁外复制一份），驱动取出交给 quinn-proto（`write_chunks`，不再复制）；
//! - 接收：驱动从 quinn-proto 取出放进来（长的块不复制；短的复制一份，不拿着整块收包缓冲），应用读走（在锁外复制）。
//!
//! 队列、两个方向的终止状态和 waker 都在这条流自己的锁里，没有整条连接共享的锁：
//! 检查队列和登记 waker 在同一个临界区里，放进数据和取走 waker 也在同一个临界区里，
//! 驱动看读的一方在不在等和记下"quinn-proto 里可能还有没搬的"也在同一个临界区里（`Shared::rx_begin`），所以不会丢唤醒。
//! 临界区里只有几次指针操作，驱动和应用很少同时碰同一条流。
//!
//! 应用这边有事要驱动做（写了数据、要结束、读走了数据而驱动之前因为额度停搬了……）时，
//! 把流放进连接的待办名单（`Connection::notify`）。同一条流在名单里最多一次（`queued`，在流的锁里改）：
//! 驱动在流的锁里清掉 `queued`、同时拿走要做的事，之后应用再有事就会重新放进名单，清标志和取走之间没有缝。
//!
//! 写的承诺：`poll_write` 返回 `Ok(n)` 表示这 n 字节已经由本地的有界缓冲接管，连接不断就一定会交给 quinn-proto；
//! `poll_flush` 等之前接受的字节都交给了 quinn-proto；`poll_shutdown` 等它们交完、FIN 也交给了 quinn-proto。
//! 返回 `Pending` 的调用什么都没有接受，可以随时取消。
//!
//! 流控：数据从 quinn-proto 取出时它就当作应用已经读了、会还信用给对方，所以驱动只预读有限的量：
//! 每条流最多 [`Limits::recv`]，所有流合计最多 [`Limits::prefetch`]。合计的额度用完时，读的一方在等（队列空了）的流
//! 每次也搬 [`Limits::grant`]：别的流不读、下游慢，都不会让它饿死。保底只有一小块，不是整条流的上限：
//! 转发读完一块会再试着读一次（登记了等待）再去写下游，下游慢时它很久不再读，看起来却一直在等。
//! 所以合计最多是 `prefetch` 加上每条在等的流一块保底。额度按实际占的内存记：每块的字节数加上 [`CHUNK_COST`]，
//! 对方一个字节一个包地发时，队列也不会攒下成千上万块。

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use quinn_proto::{ConnectionError, StreamId, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::driver::Connection;

/// 流的预读和发送缓冲的上限（字节）。
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// 每条流的接收队列（预读）最多占多少（每块另算 [`CHUNK_COST`]）。
    pub recv: usize,
    /// 每条流的发送队列最多多少：一次写进来的整块（转发的一次读）放得下两块，驱动交给 quinn-proto 的同时
    /// 应用可以接着写下一块。
    pub send: usize,
    /// 所有流的接收队列合计最多多少。用完时读的一方在等的流每次也搬 [`grant`](Self::grant)（见模块说明）。
    pub prefetch: usize,
}

/// 接收队列里每一块除了字节数另外记多少额度：它在队列里的位置（`Bytes` 本身）和分配的零头。
/// 短的块是复制出来的（不拿着整块收包缓冲，见 socket 模块的 `COPY_BELOW`），长的块拿着的缓冲不超过它的两倍，
/// 所以队列实际占的内存不超过记下的额度的两倍。
pub const CHUNK_COST: usize = 64;

impl Limits {
    /// 按连接的接收窗口定：每条流的接收队列取窗口的 1/256（16–256 KiB），发送队列是它的两倍，合计的预读取 1/8。
    /// 桌面默认 16 MiB 窗口是每条收 64 KiB、发 128 KiB、合计 2 MiB；iOS 4 MiB 窗口是 16 KiB、32 KiB、512 KiB。
    pub fn new(window: u64) -> Self {
        let recv = (window / 256).clamp(16 << 10, 256 << 10) as usize;
        let prefetch = ((window / 8) as usize).max(4 * recv);
        Limits {
            recv,
            send: 2 * recv,
            prefetch,
        }
    }

    /// 合计的预读额度用完时，读的一方在等的流每次保底搬多少：每条流上限的四分之一（桌面 16 KiB、iOS 4 KiB）。
    /// 小了转发每读一小块就要等驱动一趟、写一次下游；大了不读的流多占（合计最多多出这么多乘以在等的流数）。
    pub fn grant(&self) -> usize {
        self.recv / 4
    }
}

/// 流出错。
#[derive(Clone, Debug)]
pub enum StreamError {
    /// 对方不再收这个流（STOP_SENDING），带错误码。
    Stopped(VarInt),
    /// 对方放弃了发送（RESET_STREAM），带错误码。
    Reset(VarInt),
    /// 连接断了。
    ConnectionLost(ConnectionError),
    /// 这个方向已经由本地关掉（结束、放弃之后又写）。
    Closed,
    /// 对方发了 GOAWAY 时这个请求（双向流）一个字节都还没交出去（被流控挡着）：放弃了，对方不可能处理过它，
    /// 可以换连接重来。
    Goaway,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamError::Stopped(code) => write!(f, "对方不再收这个流（错误码 {code}）"),
            StreamError::Reset(code) => write!(f, "对方放弃了这个流（错误码 {code}）"),
            StreamError::ConnectionLost(e) => write!(f, "连接断了: {e}"),
            StreamError::Closed => f.write_str("流已经关了"),
            StreamError::Goaway => {
                f.write_str("服务器不再接受新的请求（GOAWAY），这条流没有发出去")
            }
        }
    }
}

impl std::error::Error for StreamError {}

impl From<StreamError> for io::Error {
    fn from(e: StreamError) -> Self {
        let kind = match e {
            StreamError::Stopped(_) | StreamError::Reset(_) => io::ErrorKind::ConnectionReset,
            StreamError::ConnectionLost(_) | StreamError::Closed => io::ErrorKind::NotConnected,
            StreamError::Goaway => io::ErrorKind::ConnectionAborted,
        };
        io::Error::new(kind, e)
    }
}

/// 发送方向的结束。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fin {
    No,
    /// 应用要结束：已接受的数据交完后驱动调 finish。
    Requested,
    /// FIN 已经交给 quinn-proto（或者流已经不能再发，没有 FIN 可交了）。
    Sent,
}

/// 接收队列里的数据之后是什么。
#[derive(Clone, Debug)]
pub(super) enum RecvEnd {
    Fin,
    Error(StreamError),
}

/// 流和驱动共享的状态，见模块说明。
pub(crate) struct Shared {
    pub(crate) id: StreamId,
    state: Mutex<State>,
}

struct State {
    /// 在连接的待办名单里。
    queued: bool,
    /// 应用的句柄已经 drop：驱动做完剩下的事（交出已接受的数据、结束、停止接收）就忘掉这条流。
    dropped: bool,

    // ---- 发送 ----
    tx: VecDeque<Bytes>,
    /// 已经接受、还没交给 quinn-proto 的字节（驱动取走了还没交完的也算）。
    tx_len: usize,
    /// 交给 quinn-proto 的字节总数。
    handed: u64,
    fin: Fin,
    /// 应用要放弃发送（驱动还没执行）。
    reset: Option<VarInt>,
    /// 不能再发了（对方 STOP_SENDING、连接断了、本地放弃）：之后写都报这个错。
    tx_error: Option<StreamError>,
    write_waker: Option<Waker>,

    // ---- 接收 ----
    rx: VecDeque<Bytes>,
    /// 接收队列占的额度：每块的字节数加 [`CHUNK_COST`]。
    rx_cost: usize,
    /// 队列里的数据之后是 FIN 还是错误。
    end: Option<RecvEnd>,
    /// quinn-proto 里可能还有这条流收到的数据没搬过来：预读额度用完了，或者驱动正在搬（见 `Shared::rx_begin`）。
    /// 驱动设、驱动清。
    limited: bool,
    /// 应用不再读：驱动执行停止接收（STOP_SENDING），之后搬来的数据丢掉。
    stop: Option<VarInt>,
    stopped: bool,
    read_waker: Option<Waker>,
}

impl Shared {
    /// 新开的流。`data` 是开流时就要发的数据（直接进发送队列，算作已经接受），`fin` 是发完就结束。
    /// `recv` 是有没有接收方向（本地开的单向流没有）。
    pub(crate) fn new(id: StreamId, data: Bytes, fin: bool, recv: bool) -> Arc<Self> {
        let tx_len = data.len();
        let mut tx = VecDeque::new();
        if !data.is_empty() {
            tx.push_back(data);
        }
        Arc::new(Shared {
            id,
            state: Mutex::new(State {
                queued: false,
                dropped: false,
                tx,
                tx_len,
                handed: 0,
                fin: if fin { Fin::Requested } else { Fin::No },
                reset: None,
                tx_error: None,
                write_waker: None,
                rx: VecDeque::new(),
                rx_cost: 0,
                end: (!recv).then_some(RecvEnd::Fin),
                limited: false,
                stop: None,
                stopped: !recv,
                read_waker: None,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // ---- 驱动用 ----

    /// 驱动取走这条流要做的事：发送队列里的块（移进 `chunks`，`tx_len` 不变，交完再减），和各种请求。
    /// 同时清掉 `queued`（见模块说明）。
    pub(super) fn take_work(&self, chunks: &mut Vec<Bytes>) -> Work {
        let mut st = self.lock();
        st.queued = false;
        chunks.extend(st.tx.drain(..));
        Work {
            fin: st.fin == Fin::Requested,
            reset: st.reset.take(),
            stop: st.stop.take(),
            dropped: st.dropped,
            limited: st.limited,
        }
    }

    /// 驱动交完一次：`handed` 字节交给了 quinn-proto，`rest` 是没交出去的（还给队列，放在新写的前面），
    /// `fin_sent` 是 FIN 交给了 quinn-proto（或者流已经不能再发），`error` 是之后写都要报的错（这时剩下的数据丢掉）。
    /// 写的一方在等就叫醒它（waker 放进 `wakers`，驱动这一轮结束时统一唤醒）。
    pub(super) fn tx_done(
        &self,
        rest: &mut Vec<Bytes>,
        handed: usize,
        fin_sent: bool,
        error: Option<StreamError>,
        limit: usize,
        wakers: &mut Vec<Waker>,
    ) {
        let mut st = self.lock();
        st.tx_len -= handed;
        st.handed += handed as u64;
        if fin_sent {
            st.fin = Fin::Sent;
        }
        match error {
            Some(e) => {
                rest.clear();
                st.tx.clear();
                st.tx_len = 0;
                st.fin = Fin::Sent;
                st.tx_error.get_or_insert(e);
            }
            None => {
                for chunk in rest.drain(..).rev() {
                    st.tx.push_front(chunk);
                }
            }
        }
        // 写的一方等的是：腾出了一半的空间、全交完了（flush）、FIN 交了（shutdown）、出错了
        let ready = st.tx_len <= limit / 2 || st.fin == Fin::Sent || st.tx_error.is_some();
        if ready && let Some(waker) = st.write_waker.take() {
            wakers.push(waker);
        }
    }

    /// 驱动要搬了：返回接收队列还能放多少（不超过每条流的上限），和读的一方是不是在等（队列空了）。
    /// 已经停止接收时是 None，否则之后一定要调 [`rx_push`](Self::rx_push) 记下搬的结果。
    ///
    /// 同时先记下"还有没搬的"：驱动按这里看到的决定搬多少（读的一方没在等时可能一点都不搬），
    /// 到 `rx_push` 记下实际情况之前，读的一方读空了队列、要等时就会看到它、叫驱动再来。
    /// "在不在等"的判断和这个标志在同一个临界区里，所以不会出现它在中间开始等、却没人叫驱动搬。
    pub(super) fn rx_begin(&self, limit: usize) -> Option<(usize, bool)> {
        let mut st = self.lock();
        if st.stopped || st.stop.is_some() || st.end.is_some() {
            return None;
        }
        st.limited = true;
        let waiting = st.rx_cost == 0 && st.read_waker.is_some();
        Some((limit.saturating_sub(st.rx_cost), waiting))
    }

    /// 驱动搬来了数据（几块，合起来占 `cost` 的额度，见 [`CHUNK_COST`]；可以没有）：
    /// `limited` 是 quinn-proto 里还有没搬完的，`end` 是数据之后流结束了。
    /// 已经停止接收的话数据直接丢掉，返回丢掉的占了多少额度（要还回去）。
    pub(super) fn rx_push(
        &self,
        chunks: &mut Vec<Bytes>,
        cost: usize,
        limited: bool,
        end: Option<RecvEnd>,
        wakers: &mut Vec<Waker>,
    ) -> usize {
        let mut st = self.lock();
        if st.stopped || st.stop.is_some() {
            st.limited = false;
            chunks.clear();
            return cost;
        }
        // 之前说还有没搬的（包括 `rx_begin` 记下的"正在搬"）、现在没有了，也要叫醒读的一方：
        // 它可能在等"已经到了的读完"（见 `has_unread`）
        let drained = std::mem::replace(&mut st.limited, limited) && !limited;
        st.rx.extend(chunks.drain(..));
        st.rx_cost += cost;
        if st.end.is_none() {
            st.end = end;
        }
        if (cost > 0 || st.end.is_some() || drained)
            && let Some(waker) = st.read_waker.take()
        {
            wakers.push(waker);
        }
        0
    }

    /// 停止接收已经交给了 quinn-proto（`stop` 执行了）：返回队列里丢掉的占了多少额度（要还回去）。
    pub(super) fn rx_stopped(&self) -> usize {
        let mut st = self.lock();
        st.stopped = true;
        st.limited = false;
        st.rx.clear();
        std::mem::take(&mut st.rx_cost)
    }

    /// 两个方向都出错（连接断了）：发送方向不再发，接收方向在已经到了的数据之后报错。叫醒两边。
    pub(super) fn fail(&self, error: &StreamError, wakers: &mut Vec<Waker>) {
        let mut st = self.lock();
        st.tx.clear();
        st.tx_len = 0;
        st.fin = Fin::Sent;
        st.tx_error.get_or_insert_with(|| error.clone());
        if st.end.is_none() {
            st.end = Some(RecvEnd::Error(error.clone()));
        }
        st.limited = false;
        wakers.extend(st.write_waker.take());
        wakers.extend(st.read_waker.take());
    }

    /// 对方发了 GOAWAY：还一个字节都没交给 quinn-proto 的请求（双向流，驱动只对它们调用）就放弃
    /// （两个方向都报 [`StreamError::Goaway`]，叫醒两边），返回 true。和交数据都在驱动里做，
    /// 不会出现"判断没交出去之后又交了"。
    pub(super) fn abandon_unsent(&self, wakers: &mut Vec<Waker>) -> bool {
        let mut st = self.lock();
        if st.handed > 0 || st.fin == Fin::Sent || st.reset.is_some() || st.tx_error.is_some() {
            return false;
        }
        st.tx.clear();
        st.tx_len = 0;
        st.fin = Fin::Sent;
        st.tx_error = Some(StreamError::Goaway);
        if st.end.is_none() {
            st.end = Some(RecvEnd::Error(StreamError::Goaway));
        }
        wakers.extend(st.write_waker.take());
        wakers.extend(st.read_waker.take());
        true
    }

    /// 应用的句柄 drop 了，而且驱动没有剩下要做的事了：可以忘掉这条流。
    pub(super) fn finished(&self) -> bool {
        let st = self.lock();
        st.dropped
            && !st.queued
            && st.tx.is_empty()
            && st.fin == Fin::Sent
            && (st.stopped || st.end.is_some())
            && st.stop.is_none()
    }

    // ---- 应用用 ----

    /// 应用这边有事了：没在名单里就放进去（返回 true，调用方在锁外通知驱动）。
    fn mark(st: &mut State) -> bool {
        !std::mem::replace(&mut st.queued, true)
    }
}

/// 驱动从一条流取走的请求。
pub(super) struct Work {
    pub(super) fin: bool,
    pub(super) reset: Option<VarInt>,
    pub(super) stop: Option<VarInt>,
    pub(super) dropped: bool,
    pub(super) limited: bool,
}

/// 一条 QUIC 流（双向；本地开的单向流只能写）。读写可以在同一个任务里交替进行（转发的两个方向）。
///
/// drop 时：已经接受的数据照样发完，再发 FIN（没有结束、没有放弃过的话）；接收方向停止（没读完的话）。
pub struct Stream {
    shared: Arc<Shared>,
    conn: Connection,
    /// 读时从队列里取出、要复制给调用方的块（在锁外复制）。
    taken: Vec<Bytes>,
}

impl Stream {
    pub(super) fn new(shared: Arc<Shared>, conn: Connection) -> Self {
        Stream {
            shared,
            conn,
            taken: Vec::new(),
        }
    }

    fn limits(&self) -> Limits {
        self.conn.limits()
    }

    /// 应用这边有事了：没在名单里就放进去、通知驱动（在流的锁外调用）。
    fn notify(&self, queued: bool) {
        if queued {
            self.conn.notify(self.shared.clone());
        }
    }

    /// 读走了 `bytes` 字节，其中 `chunks` 块整块取走了：还它们占的额度；之前因为额度停搬了、
    /// 队列又降到一半以下，就让驱动接着搬。在锁里调用，返回要不要通知驱动。
    fn consumed(&self, st: &mut State, bytes: usize, chunks: usize) -> bool {
        let cost = bytes + chunks * CHUNK_COST;
        st.rx_cost -= cost;
        self.conn.prefetch_release(cost);
        st.limited && st.rx_cost <= self.limits().recv / 2 && Shared::mark(st)
    }

    /// 读一块数据，最多 `max` 字节。`Ok(None)` 是读到了结尾（FIN，或者已经停止接收）。
    pub fn poll_read_chunk(
        &mut self,
        cx: &mut Context<'_>,
        max: usize,
    ) -> Poll<Result<Option<Bytes>, StreamError>> {
        let mut st = self.shared.lock();
        if let Some(front) = st.rx.front_mut() {
            let (chunk, whole) = if front.len() > max {
                (front.split_to(max), 0)
            } else {
                (st.rx.pop_front().expect("队列不空"), 1)
            };
            let notify = self.consumed(&mut st, chunk.len(), whole);
            drop(st);
            self.notify(notify);
            return Poll::Ready(Ok(Some(chunk)));
        }
        if let Some(end) = Self::end(&st) {
            return Poll::Ready(end.map(|()| None));
        }
        self.wait_read(st, cx)
    }

    /// 读进 `out`（尽量读满）。读到结尾时什么都不放、返回 `Ok`。
    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self.shared.lock();
        if st.rx.is_empty() {
            if let Some(end) = Self::end(&st) {
                return Poll::Ready(end.map_err(io::Error::from));
            }
            return self.wait_read(st, cx).map_err(io::Error::from);
        }
        // 在锁里只取块（引用计数），复制在锁外做
        let mut room = out.remaining();
        let (mut taken, mut whole) = (0, 0);
        while room > 0
            && let Some(front) = st.rx.front_mut()
        {
            let chunk = if front.len() > room {
                front.split_to(room)
            } else {
                whole += 1;
                st.rx.pop_front().expect("队列不空")
            };
            room -= chunk.len();
            taken += chunk.len();
            self.taken.push(chunk);
        }
        let notify = self.consumed(&mut st, taken, whole);
        drop(st);
        self.notify(notify);
        for chunk in self.taken.drain(..) {
            out.put_slice(&chunk);
        }
        Poll::Ready(Ok(()))
    }

    /// 队列空了时的结尾：FIN 或停止接收是 `Ok(())`，出错是错误，还没结束是 None。
    fn end(st: &State) -> Option<Result<(), StreamError>> {
        if (st.stopped || st.stop.is_some()) && st.end.is_none() {
            return Some(Ok(()));
        }
        match &st.end {
            Some(RecvEnd::Fin) => Some(Ok(())),
            Some(RecvEnd::Error(e)) => Some(Err(e.clone())),
            None => None,
        }
    }

    /// 队列空、还没结束：登记 waker。之前因为额度停搬了的话让驱动接着搬（读的一方在等，不受合计预读的限制）。
    fn wait_read<T>(
        &self,
        mut st: MutexGuard<'_, State>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<T, StreamError>> {
        match &mut st.read_waker {
            Some(w) if w.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
        let notify = st.limited && Shared::mark(&mut st);
        drop(st);
        self.notify(notify);
        Poll::Pending
    }

    /// 读一块数据，见 [`poll_read_chunk`](Self::poll_read_chunk)。
    pub async fn read_chunk(&mut self, max: usize) -> Result<Option<Bytes>, StreamError> {
        std::future::poll_fn(|cx| self.poll_read_chunk(cx, max)).await
    }

    /// quinn-proto 里可能还有已经到了、没搬到接收队列的数据（驱动会搬过来；驱动正在搬时也算）。
    /// 变成 false 时在等着读的一方会被叫醒。
    pub fn has_unread(&self) -> bool {
        self.shared.lock().limited
    }

    /// 写：接受一部分（发送队列有空时），见模块说明的"写的承诺"。
    pub fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, StreamError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let limit = self.limits().send;
        let mut st = self.shared.lock();
        if let Some(e) = &st.tx_error {
            return Poll::Ready(Err(e.clone()));
        }
        if st.fin != Fin::No || st.reset.is_some() {
            return Poll::Ready(Err(StreamError::Closed));
        }
        // 整块接受（放不下就等驱动交出去一些）：转发每次写的是它读到的一整块，大小差不多，
        // 切成大小不一的块会让分配器的内存碎得多。放不下的大块切成半个队列那么大的一样大的块
        let room = limit.saturating_sub(st.tx_len);
        let n = if buf.len() <= room {
            buf.len()
        } else if room >= limit / 2 {
            limit / 2
        } else {
            match &mut st.write_waker {
                Some(w) if w.will_wake(cx.waker()) => {}
                slot => *slot = Some(cx.waker().clone()),
            }
            return Poll::Pending;
        };
        drop(st);
        // 复制在锁外：这期间只有驱动会动 tx_len，而且只会减少，空间不会变小
        let chunk = Bytes::copy_from_slice(&buf[..n]);
        let mut st = self.shared.lock();
        if let Some(e) = &st.tx_error {
            return Poll::Ready(Err(e.clone()));
        }
        st.tx.push_back(chunk);
        st.tx_len += n;
        let notify = Shared::mark(&mut st);
        drop(st);
        self.notify(notify);
        Poll::Ready(Ok(n))
    }

    /// 等之前接受的字节都交给 quinn-proto。
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        let mut st = self.shared.lock();
        if let Some(e) = &st.tx_error {
            return Poll::Ready(Err(e.clone()));
        }
        if st.tx_len == 0 {
            return Poll::Ready(Ok(()));
        }
        match &mut st.write_waker {
            Some(w) if w.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
        Poll::Pending
    }

    /// 结束发送：等之前接受的字节交完、FIN 也交给 quinn-proto。对方已经不收了（STOP_SENDING）也算完成。
    pub fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        let mut st = self.shared.lock();
        match &st.tx_error {
            Some(StreamError::ConnectionLost(e)) => {
                return Poll::Ready(Err(StreamError::ConnectionLost(e.clone())));
            }
            Some(_) => return Poll::Ready(Ok(())),
            None => {}
        }
        if st.reset.is_some() || st.fin == Fin::Sent {
            return Poll::Ready(Ok(()));
        }
        let notify = st.fin == Fin::No && Shared::mark(&mut st);
        st.fin = Fin::Requested;
        match &mut st.write_waker {
            Some(w) if w.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
        drop(st);
        self.notify(notify);
        Poll::Pending
    }

    /// 不再读：丢掉没读的数据，让对方停止发送（STOP_SENDING）。之后读都是结尾。
    pub fn stop(&mut self, code: VarInt) {
        let mut st = self.shared.lock();
        if st.stopped || st.stop.is_some() {
            return;
        }
        st.stop = Some(code);
        let dropped = std::mem::take(&mut st.rx_cost);
        st.rx.clear();
        st.read_waker = None;
        let notify = Shared::mark(&mut st);
        drop(st);
        self.conn.prefetch_release(dropped);
        self.notify(notify);
    }

    /// 放弃发送：没发的数据丢掉，对方收到 RESET_STREAM。之后写都报错。
    pub fn reset(&mut self, code: VarInt) {
        let mut st = self.shared.lock();
        if st.fin == Fin::Sent || st.reset.is_some() || st.tx_error.is_some() {
            return;
        }
        // 队列里的数据由驱动丢掉（它可能正拿着一部分在交，计数由它一起清）
        st.reset = Some(code);
        let notify = Shared::mark(&mut st);
        drop(st);
        self.notify(notify);
    }

    /// 有字节交给了 quinn-proto（可能已经发出去了）。没有的话，连接断了也能确定对方没收到过这条流上的任何数据。
    pub fn submitted(&self) -> bool {
        self.shared.lock().handed > 0
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        st.dropped = true;
        st.read_waker = None;
        st.write_waker = None;
        // 已经接受的数据照样发完再结束（没结束、没放弃、没出错的话）
        if st.fin == Fin::No && st.reset.is_none() && st.tx_error.is_none() {
            st.fin = Fin::Requested;
        }
        // 没读完就停止接收
        if !st.stopped && st.stop.is_none() && st.end.is_none() {
            st.stop = Some(VarInt::from_u32(0));
        }
        let dropped = std::mem::take(&mut st.rx_cost);
        st.rx.clear();
        let notify = Shared::mark(&mut st);
        drop(st);
        self.conn.prefetch_release(dropped);
        self.notify(notify);
    }
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("id", &self.shared.id)
            .finish()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Stream::poll_read(self.get_mut(), cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Stream::poll_write(self.get_mut(), cx, buf).map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Stream::poll_flush(self.get_mut(), cx).map_err(io::Error::from)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_finish(cx).map_err(io::Error::from)
    }
}

#[cfg(test)]
pub(super) fn test_shared(stream: &Stream) -> &Arc<Shared> {
    &stream.shared
}

#[cfg(test)]
impl Shared {
    /// 测试用：接收队列占的额度。
    pub(super) fn rx_cost(&self) -> usize {
        self.lock().rx_cost
    }

    /// 测试用：取走接收队列里的块（占的额度不动，流放掉时照样还），返回每块的长度、
    /// 和它背后的缓冲从这块开头算起有多大（只有这块独占那块缓冲时看得出来，否则是 None）。
    pub(super) fn take_rx_buffers(&self) -> Vec<(usize, Option<usize>)> {
        let mut st = self.lock();
        st.rx
            .drain(..)
            .map(|chunk| (chunk.len(), chunk.try_into_mut().ok().map(|b| b.capacity())))
            .collect()
    }
}
