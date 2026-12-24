//! 流上的 UDP 通道：一条流上两个方向都是一个个带地址的帧（trojan、vless 的 XUDP）。
//! 排队、拼帧、预算、谁来写都和协议无关，协议只给帧头的编解码（[`UdpFraming`]），见 docs/design/trojan.md 3.3。

use std::future::poll_fn;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use bytes::BufMut;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_util::io::poll_read_buf;

use crate::budget::{Budget, Held, Permit};
use crate::dial::{Packet, PacketFuture, PacketRecv, PacketSend, Stream};
use crate::protocol::{UdpFraming, UdpFrom, UdpHead};
use crate::session::Address;

/// 在 `stream`（请求头已经发了）上建 UDP 通道。`first` 是建通道的那个 flow 的目标。
pub fn channel(
    stream: Stream,
    framing: &'static UdpFraming,
    first: &Address,
    budget: &Budget,
) -> Packet {
    let (send, recv) = split(stream, framing, first, budget);
    (Box::new(send), Box::new(recv))
}

fn split(
    stream: Stream,
    framing: &'static UdpFraming,
    first: &Address,
    budget: &Budget,
) -> (UdpSend, UdpRecv) {
    let (queue_tx, queue_rx) = mpsc::channel(SEND_QUEUE);
    let send = UdpSend {
        framing,
        queue: queue_tx,
        head: Vec::new(),
    };
    let recv = UdpRecv {
        framing,
        first: first.clone(),
        stream,
        queue: queue_rx,
        writing: Writing::Idle,
        next: None,
        unflushed: false,
        rbuf: Vec::new(),
        rpos: 0,
        head: None,
        permit: None,
        skip: 0,
        budget: budget.clone(),
    };
    (send, recv)
}

/// UDP 通道的发送队列能排几个包。排队的包都占着 `udp-buffer` 预算，所以总量另有上限；
/// 个数要够接住一阵突发（QUIC 一次发十几个包），映射的任务一口气处理完才轮到收包任务去写。
const SEND_QUEUE: usize = 64;
/// 帧的数据比这长时，先向 `udp-buffer` 申请额度再收进缓冲；短的不申请（每个通道最多多占这么多）。
const SMALL_FRAME: usize = 2 * 1024;
/// 每次从流里至少读多少字节。
const READ_CHUNK: usize = 2 * 1024;
/// 收完一个大的帧后，读缓冲缩回这么大。
const KEEP_READ_CAPACITY: usize = 4 * 1024;
/// 一次 `ready` 里最多写几个帧、处理几个丢掉的帧，到了就让出（先唤醒自己），读写两个方向谁也饿不着谁。
const BATCH: usize = 32;
/// 队列里排着好几个帧时，拼在一起一次写进流，最多拼到这么多字节：一条 TLS 记录装得下（16 KiB），
/// 套 ws 时加上 8 字节的帧头也装得下（transport/ws.rs）。这样一批帧只封一条记录、只发一次。
const COALESCE: usize = 16 * 1024 - 8;

/// UDP 通道的发送端：加上帧头放进队列就返回，由接收端写进流（docs/design/trojan.md 3.3「谁来写」）。
struct UdpSend {
    framing: &'static UdpFraming,
    queue: mpsc::Sender<Held>,
    /// 拼帧头用，每个包重用。帧头原地加在数据前面，数据不复制。
    head: Vec<u8>,
}

impl PacketSend for UdpSend {
    fn send_to(&mut self, mut packet: Held, to: &Address) -> io::Result<()> {
        self.head.clear();
        // 太大的包放不进一个帧，丢掉（不拆成几个帧：那样就不是一个包了）
        (self.framing.write_head)(&mut self.head, to, packet.data().len())?;
        packet.prepend(&self.head);
        match self.queue.try_send(packet) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(packet)) => {
                packet.counters().channel_queue_rejects.inc();
                Err(io::ErrorKind::WouldBlock.into())
            }
            // 接收端没了：映射正在删这个通道
            Err(TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

/// UDP 通道的接收端，拥有整条流：[`ready`](PacketRecv::ready) 同时推进"把队列里的帧写进流"和"读帧"。
/// 映射的收包任务一直在 `ready` 和 `try_recv` 之间循环，所以写也一直有人推进；
/// 队列来了新包时 `poll_recv` 登记过的唤醒会叫醒它。读写的进度都存在这里，`ready` 中途取消不丢、不重发。
struct UdpRecv {
    framing: &'static UdpFraming,
    /// 建通道的那个 flow 的目标：帧里没写发送方时就是它。
    first: Address,
    stream: Stream,
    queue: mpsc::Receiver<Held>,
    /// 正在写的一块，和写到了哪里。
    writing: Writing,
    /// 从队列里取出来、上一批拼不下的帧，下一块从它开始。
    next: Option<Held>,
    /// 写过帧还没 flush。TLS、ws 不 flush 可能不发出去。
    unflushed: bool,
    /// 读上来的字节，`rbuf[rpos..]` 是还没处理的（`head` 是 Some 时从当前帧的数据开始）。
    /// 处理过的部分不马上挪走：一次读进来好几个帧时，每交出一个帧都把后面的往前挪一遍不划算，
    /// 处理完了从头用，要再读时才把剩下的半个帧挪到前面。
    rbuf: Vec<u8>,
    rpos: usize,
    /// 当前帧的帧头（已经处理过了）。
    head: Option<UdpHead>,
    /// 当前帧向 `udp-buffer` 申请的额度，交出去时还回去（映射交给会话时会再按回包申请）。
    permit: Option<Permit>,
    /// 不要的帧（见 [`admit`](Self::admit)）还有多少字节没读完，读到就扔掉，下一帧照样对齐。
    skip: usize,
    budget: Budget,
}

/// 正在写进流的一块。写完才丢掉，帧的预算才还回去。
enum Writing {
    Idle,
    /// 一个帧，和写到了哪里。
    One(Held, usize),
    /// 好几个帧拼成的一块（不超过 [`COALESCE`]）、写到了哪里，和这些帧的预算。
    Batch {
        buf: Vec<u8>,
        pos: usize,
        _permit: Permit,
    },
}

impl UdpRecv {
    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_write(cx)?;
        self.poll_read(cx)
    }

    /// 把队列里的帧写进流，写完 flush。底层写满（Pending）时停下，不影响读：
    /// 两边发送缓冲都满时，收包还得继续，对方才能腾出地方。
    ///
    /// 队列里只有一个帧时直接写它，不复制、不等凑批；排着好几个时拼成一块（[`COALESCE`]）一次写：
    /// TLS 每次写封一条记录、马上发出去，一个帧一次写就是一个包一条记录、一次系统调用。
    fn poll_write(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        let mut frames = 0;
        loop {
            let (data, pos) = match &mut self.writing {
                Writing::One(packet, pos) => (packet.data(), pos),
                Writing::Batch { buf, pos, .. } => (&buf[..], pos),
                Writing::Idle => {
                    if frames >= BATCH {
                        // 队列里可能还有，让出一次再写
                        cx.waker().wake_by_ref();
                        break;
                    }
                    match self.take_block(cx, &mut frames) {
                        Some(block) => self.writing = block,
                        // 没有包了（Pending 已经登记了唤醒），或者发送端没了
                        None => break,
                    }
                    continue;
                }
            };
            match Pin::new(&mut self.stream).poll_write(cx, &data[*pos..]) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => {
                    *pos += n;
                    self.unflushed = true;
                    if *pos == data.len() {
                        self.writing = Writing::Idle;
                    }
                }
                Poll::Ready(Err(e)) => return Err(e),
                // 底层写满了：前面写进去的可能还在缓冲里，照样去 flush，不能就此返回
                Poll::Pending => break,
            }
        }
        if self.unflushed {
            match Pin::new(&mut self.stream).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.unflushed = false,
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => {}
            }
        }
        Ok(())
    }

    /// 从队列取下一块要写的（`frames` 加上取了几个帧）：后面没有排着的就是这一个帧；
    /// 排着的就接着取，拼进一块，拼不下的留到下一块。没有帧时返回 None。
    fn take_block(&mut self, cx: &mut TaskContext<'_>, frames: &mut usize) -> Option<Writing> {
        let first = match self.next.take() {
            Some(packet) => packet,
            None => match self.queue.poll_recv(cx) {
                Poll::Ready(Some(packet)) => packet,
                Poll::Ready(None) | Poll::Pending => return None,
            },
        };
        *frames += 1;
        let second = match self.queue.poll_recv(cx) {
            Poll::Ready(Some(packet)) => packet,
            Poll::Ready(None) | Poll::Pending => return Some(Writing::One(first, 0)),
        };
        if first.data().len() + second.data().len() > COALESCE {
            self.next = Some(second);
            return Some(Writing::One(first, 0));
        }
        let mut buf = Vec::with_capacity(COALESCE);
        buf.extend_from_slice(first.data());
        let mut permit = first.into_permit();
        let mut more = Some(second);
        while let Some(packet) = more.take() {
            if buf.len() + packet.data().len() > COALESCE {
                self.next = Some(packet);
                break;
            }
            buf.extend_from_slice(packet.data());
            permit.merge(packet.into_permit());
            *frames += 1;
            if *frames < BATCH
                && let Poll::Ready(Some(packet)) = self.queue.poll_recv(cx)
            {
                more = Some(packet);
            }
        }
        Some(Writing::Batch {
            buf,
            pos: 0,
            _permit: permit,
        })
    }

    /// 读缓冲里还没处理的字节。
    fn unread(&self) -> &[u8] {
        &self.rbuf[self.rpos..]
    }

    /// 处理掉 `n` 个字节。都处理完了就从头用缓冲。
    fn consume(&mut self, n: usize) {
        self.rpos += n;
        if self.rpos == self.rbuf.len() {
            self.rbuf.clear();
            self.rpos = 0;
        }
    }

    /// 这个帧要不要收：不是包的帧不要；还没收齐的大帧先申请额度，申请不到也不要。
    fn admit(&mut self, head: &UdpHead) -> bool {
        if head.from == UdpFrom::NotPacket {
            return false;
        }
        if head.len > SMALL_FRAME && self.unread().len() < head.len {
            self.permit = self.budget.try_take(head.len);
            if self.permit.is_none() {
                tracing::debug!("UDP 缓冲预算不够，丢掉服务器发来的 {} 字节的包", head.len);
                return false;
            }
        }
        true
    }

    /// 读到有一个完整的帧为止。
    fn poll_read(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut skipped = 0;
        loop {
            // 先处理缓冲里已有的：扔掉要跳过的、解析帧头
            if self.skip > 0 {
                let n = self.skip.min(self.unread().len());
                self.consume(n);
                self.skip -= n;
            }
            let need = if self.skip > 0 {
                self.skip
            } else if let Some(head) = &self.head {
                let have = self.unread().len();
                if have >= head.len {
                    return Poll::Ready(Ok(()));
                }
                head.len - have
            } else {
                match (self.framing.decode_head)(self.unread())? {
                    Ok(head) => {
                        self.consume(head.size);
                        if !self.admit(&head) {
                            self.skip = head.len;
                            skipped += 1;
                            if skipped >= BATCH {
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                            continue;
                        }
                        self.head = Some(head);
                        continue;
                    }
                    Err(needed) => needed - self.unread().len(),
                }
            };
            // 不够，从流里再读。先把没处理完的（最多一个帧）挪到最前面，一次读最多挪一次
            if self.rpos > 0 {
                self.rbuf.drain(..self.rpos);
                self.rpos = 0;
            }
            // 跳过的数据也读进缓冲再扔，最多读 READ_CHUNK
            let want = if self.skip > 0 {
                need.min(READ_CHUNK)
            } else {
                need.max(READ_CHUNK)
            };
            // 读进 Vec 还没初始化的空间（poll_read_buf），不用每次先清零：大帧分很多小段到达、
            // 或者只是入队把收包任务叫醒时，同一段空间不会被一遍遍清零
            self.rbuf.reserve(want);
            let mut spare = (&mut self.rbuf).limit(want);
            let result = poll_read_buf(Pin::new(&mut self.stream), cx, &mut spare);
            match result {
                Poll::Ready(Ok(0)) => {
                    let clean = self.unread().is_empty() && self.head.is_none() && self.skip == 0;
                    return Poll::Ready(Err(if clean {
                        io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "服务器关闭了 UDP 通道的连接",
                        )
                    } else {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "UDP 帧没收完连接就断了")
                    }));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// 缓冲里有完整的帧就交出去：拷进 `buf`，返回长度和发送方。返回值同 [`PacketRecv::try_recv`]：
    /// `Ok(None)` 是丢掉了一个包，没有完整的帧时返回 `WouldBlock`。
    fn take(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Address)>> {
        if self.head.is_none() && self.skip == 0 {
            match (self.framing.decode_head)(self.unread())? {
                // 只有整个包都在缓冲里才拿出来：没收完的交给 ready 去收（申请额度也在那里），不是包的帧也由它跳过
                Ok(head)
                    if head.from != UdpFrom::NotPacket
                        && self.unread().len() >= head.size + head.len =>
                {
                    self.consume(head.size);
                    self.head = Some(head);
                }
                _ => return Err(io::ErrorKind::WouldBlock.into()),
            }
        }
        let Some(head) = &self.head else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        if self.unread().len() < head.len {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let len = head.len;
        let head = self.head.take().expect("刚看过");
        let fits = buf.len() >= len;
        if fits {
            buf[..len].copy_from_slice(&self.unread()[..len]);
        }
        self.consume(len);
        self.permit = None;
        if self.rbuf.capacity() > KEEP_READ_CAPACITY && self.unread().len() <= KEEP_READ_CAPACITY {
            self.rbuf.drain(..self.rpos);
            self.rpos = 0;
            self.rbuf.shrink_to(KEEP_READ_CAPACITY);
        }
        if !fits {
            // 调用方的缓冲比帧小（映射给的是 MAX_PACKET，不会发生）：丢掉这个包
            tracing::debug!("收包缓冲放不下服务器发来的 {len} 字节的包，丢掉");
            return Ok(None);
        }
        let from = match head.from {
            UdpFrom::Addr(addr) => addr,
            UdpFrom::First => self.first.clone(),
            UdpFrom::NotPacket => unreachable!("不是包的帧不存进 head"),
        };
        Ok(Some((len, from)))
    }
}

impl PacketRecv for UdpRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(poll_fn(move |cx| self.poll_ready(cx)))
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        Ok(self.take(buf)?.map(|(len, from)| (0..len, from)))
    }
}

#[cfg(test)]
mod tests;
