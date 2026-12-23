//! trojan 出站：协议本身（请求头、流上的 UDP 帧），见 docs/design/trojan.md。
//! 下面套不套 TLS、传输层，经不经过 detour，由 [`Stack`] 决定（docs/design/layers.md）。

use std::future::poll_fn;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use anyhow::bail;
use bytes::BufMut;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_util::io::poll_read_buf;

use super::server::Via;
use super::stack::{Stack, StackConfig};
use crate::config::{LimitsConfig, TrojanOutboundConfig};
use crate::dial::{
    Budget, Dialer, Held, Packet, PacketFuture, PacketRecv, PacketSend, Permit, Stream,
};
use crate::dns::Dns;
use crate::protocol::trojan::{self, KEY_LEN, UdpHead};
use crate::session::Address;

pub struct Trojan {
    /// 密码算出的 key，不留明文。
    key: [u8; KEY_LEN],
    udp: bool,
    stack: Stack,
}

impl Trojan {
    pub fn new(
        config: &TrojanOutboundConfig,
        dns: &Dns,
        dialer: &Dialer,
        limits: &LimitsConfig,
    ) -> anyhow::Result<Self> {
        if config.password.expose().is_empty() {
            bail!("password 不能为空");
        }
        let stack = Stack::new(
            StackConfig {
                server: &config.server,
                tls: Some(&config.tls),
                transport: config.transport.as_ref(),
                server_resolver: config.server_resolver.as_deref(),
                node: &config.tag,
                limits,
            },
            dns,
            dialer,
        )?;
        Ok(Trojan {
            key: trojan::key(config.password.expose()),
            udp: config.udp,
            stack,
        })
    }

    pub fn udp(&self) -> bool {
        self.udp
    }

    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    pub async fn connect(&self, via: Via<'_>, dst: &Address, dns: &Dns) -> io::Result<Stream> {
        self.open(via, dns, trojan::CMD_CONNECT, dst).await
    }

    /// UDP 通道：一条 `CMD=3` 的 trojan 连接，见 docs/design/trojan.md 3.3。
    /// `first` 是建通道的那个 flow 的目标，写进请求头；之后每个帧带自己的目标。
    pub async fn connect_packet(
        &self,
        via: Via<'_>,
        dns: &Dns,
        first: &Address,
        budget: &Budget,
    ) -> io::Result<Packet> {
        let stream = self
            .open(via, dns, trojan::CMD_UDP_ASSOCIATE, first)
            .await?;
        let (queue_tx, queue_rx) = mpsc::channel(SEND_QUEUE);
        let send = UdpSend {
            queue: queue_tx,
            head: Vec::with_capacity(trojan::MAX_UDP_HEAD),
        };
        let recv = UdpRecv {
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
        Ok((Box::new(send), Box::new(recv)))
    }

    /// 连到节点、握完 TLS 和传输层（都是可选的）、发出请求头（已经 flush），返回之后透传数据的流。
    /// 请求头不等第一段数据：服务器先说话的协议客户端一直不写（docs/design/trojan.md 3.1）。
    /// ws early data 时请求头和第一段数据一起进 Upgrade 请求。
    async fn open(&self, via: Via<'_>, dns: &Dns, cmd: u8, dst: &Address) -> io::Result<Stream> {
        let mut header = Vec::with_capacity(trojan::MAX_HEADER);
        trojan::write_header(&mut header, &self.key, cmd, dst)?;
        let (stream, _) = self.stack.open(via, dns, header).await?;
        Ok(stream)
    }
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
    queue: mpsc::Sender<Held>,
    /// 拼帧头用，每个包重用。帧头原地加在数据前面，数据不复制。
    head: Vec<u8>,
}

impl PacketSend for UdpSend {
    fn send_to(&mut self, mut packet: Held, to: &Address) -> io::Result<()> {
        self.head.clear();
        // 超过 65535 字节的包放不进一个帧，丢掉（不拆成几个帧：那样就不是一个包了）
        trojan::write_udp_head(&mut self.head, to, packet.data().len())?;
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
    /// 申请不到额度的帧还有多少字节没读完，读到就扔掉，下一帧照样对齐。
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
                match trojan::decode_udp_head(self.unread())? {
                    Ok(head) => {
                        self.consume(head.size);
                        if head.len > SMALL_FRAME && self.unread().len() < head.len {
                            match self.budget.try_take(head.len) {
                                Some(permit) => self.permit = Some(permit),
                                None => {
                                    tracing::debug!(
                                        "UDP 缓冲预算不够，丢掉 trojan 发来的 {} 字节的包",
                                        head.len
                                    );
                                    self.skip = head.len;
                                    skipped += 1;
                                    if skipped >= BATCH {
                                        cx.waker().wake_by_ref();
                                        return Poll::Pending;
                                    }
                                    continue;
                                }
                            }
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
                            "服务器关闭了 trojan 的 UDP 连接",
                        )
                    } else {
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "trojan 的 UDP 帧没收完连接就断了",
                        )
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
            match trojan::decode_udp_head(self.unread())? {
                // 只有整个帧都在缓冲里才拿出来：没收完的交给 ready 去收（申请额度也在那里）
                Ok(head) if self.unread().len() >= head.size + head.len => {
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
            tracing::debug!("收包缓冲放不下 trojan 发来的 {len} 字节的包，丢掉");
            return Ok(None);
        }
        Ok(Some((len, head.addr)))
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

/// 检查 ws 的设置，定下 Host（docs/design/trojan.md 第 1 节的表）。
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dial::ByteBudget;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncRead, ReadBuf};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// 直接在一条管道上建 UDP 通道两端，另一头是"服务器"。
    fn channel(
        capacity: usize,
        budget: usize,
    ) -> (UdpSend, UdpRecv, DuplexStream, Arc<ByteBudget>) {
        let (mine, theirs) = tokio::io::duplex(capacity);
        let rejected = REJECTED.with(|r| r.clone());
        let budget = Arc::new(ByteBudget::with_rejection(budget, move || {
            rejected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }));
        let (tx, rx) = mpsc::channel(SEND_QUEUE);
        let send = UdpSend {
            queue: tx,
            head: Vec::new(),
        };
        let recv = UdpRecv {
            stream: Box::new(mine),
            queue: rx,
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
        (send, recv, theirs, budget)
    }

    thread_local! {
        /// 这个测试线程上预算不够被拒绝的次数。
        static REJECTED: Arc<std::sync::atomic::AtomicU64> = Arc::default();
    }

    fn rejected() -> u64 {
        REJECTED.with(|r| r.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn held(budget: &Arc<ByteBudget>, data: &[u8]) -> Held {
        Held::with_headroom(budget, data, crate::dial::HEADROOM).unwrap()
    }

    fn frame(from: &str, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        trojan::write_udp(&mut out, &Address::parse(from).unwrap(), data).unwrap();
        out
    }

    /// 等一个包。
    async fn next(recv: &mut UdpRecv) -> (Vec<u8>, Address) {
        let mut buf = vec![0u8; 65535];
        loop {
            match recv.try_recv(&mut buf) {
                Ok(Some((range, from))) => return (buf[range].to_vec(), from),
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::timeout(Duration::from_secs(5), recv.ready())
                        .await
                        .expect("等包超时")
                        .unwrap()
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    /// 对方一直不说话：只靠入队把收包任务叫醒，包也要发出去。
    #[tokio::test]
    async fn send_wakes_reader() {
        let (mut send, mut recv, mut server, budget) = channel(4096, 1 << 20);
        let reader = tokio::spawn(async move {
            // 一直等，直到通道关闭
            let _ = recv.ready().await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        send.send_to(held(&budget, b"hi"), &Address::parse("1.2.3.4:53").unwrap())
            .unwrap();
        let expected = frame("1.2.3.4:53", b"hi");
        let mut got = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut got))
            .await
            .expect("入队后没人写")
            .unwrap();
        assert_eq!(got, expected);
        reader.abort();
        // 写完才还预算
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(budget.available(), 1 << 20);
    }

    /// 写被堵住（对方不读）时照样收包；对方开始读后，写完的部分不重发。
    #[tokio::test]
    async fn write_blocked_still_reads() {
        let (mut send, mut recv, mut server, budget) = channel(256, 1 << 20);
        let to = Address::parse("1.2.3.4:53").unwrap();
        for _ in 0..4 {
            send.send_to(held(&budget, &[7; 200]), &to).unwrap();
        }
        server
            .write_all(&frame("5.6.7.8:9", b"back"))
            .await
            .unwrap();
        let (data, from) = next(&mut recv).await;
        assert_eq!(
            (data.as_slice(), from),
            (&b"back"[..], Address::parse("5.6.7.8:9").unwrap())
        );
        // 现在对方读：4 个帧完整、按顺序
        let reader = tokio::spawn(async move {
            loop {
                if recv.ready().await.is_err() {
                    break;
                }
            }
        });
        let one = frame("1.2.3.4:53", &[7; 200]);
        let mut got = vec![0u8; one.len() * 4];
        tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, one.repeat(4));
        reader.abort();
    }

    /// 对方一直在发：上行的包也能发出去，不被下行饿死。
    #[tokio::test]
    async fn downlink_does_not_starve_uplink() {
        let (mut send, mut recv, server, budget) = channel(64 * 1024, 1 << 20);
        let (mut server_read, mut server_write) = tokio::io::split(server);
        let flood = tokio::spawn(async move {
            let f = frame("5.6.7.8:9", &[1; 100]);
            while server_write.write_all(&f).await.is_ok() {}
        });
        // 先收几个，确认在下行
        next(&mut recv).await;
        send.send_to(held(&budget, b"up"), &Address::parse("1.2.3.4:53").unwrap())
            .unwrap();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                if recv.ready().await.is_err() {
                    break;
                }
                while let Ok(Some(_)) = recv.try_recv(&mut buf) {}
            }
        });
        let expected = frame("1.2.3.4:53", b"up");
        let mut got = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), server_read.read_exact(&mut got))
            .await
            .expect("上行被饿死")
            .unwrap();
        assert_eq!(got, expected);
        flood.abort();
        reader.abort();
    }

    /// 帧一个字节一个字节地到，每到一个字节都取消一次 ready：正好收到一次，不丢不重。
    #[tokio::test]
    async fn ready_is_cancel_safe() {
        let (_send, mut recv, mut server, _budget) = channel(65536, 1 << 20);
        let mut bytes = frame("a.com:80", &[9; 3000]);
        bytes.extend(frame("1.2.3.4:5", b"next"));
        for b in &bytes {
            server.write_all(&[*b]).await.unwrap();
            // 只 poll 一次（读到这个字节），然后取消
            let mut ready = recv.ready();
            poll_fn(|cx| {
                let _ = ready.as_mut().poll(cx);
                Poll::Ready(())
            })
            .await;
        }
        let (data, from) = next(&mut recv).await;
        assert_eq!(data, vec![9; 3000]);
        assert_eq!(from, Address::parse("a.com:80").unwrap());
        let (data, _) = next(&mut recv).await;
        assert_eq!(data, b"next");
    }

    /// 预算不够收大帧：扔掉这一帧，下一帧照样对齐；交出去时额度还回去。
    #[tokio::test]
    async fn big_frame_without_budget_is_skipped() {
        let (_send, mut recv, mut server, budget) = channel(65536, 4000);
        let mut bytes = frame("1.2.3.4:5", &[1; 5000]);
        bytes.extend(frame("1.2.3.4:5", &[2; 3000]));
        bytes.extend(frame("1.2.3.4:5", b"small"));
        // 分两次写，让大帧不能一次就在缓冲里收齐
        server.write_all(&bytes[..100]).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(10), recv.ready()).await;
        server.write_all(&bytes[100..]).await.unwrap();
        let (data, _) = next(&mut recv).await;
        assert_eq!(data, vec![2; 3000]);
        let (data, _) = next(&mut recv).await;
        assert_eq!(data, b"small");
        assert_eq!(budget.available(), 4000);
        assert_eq!(rejected(), 1, "扔掉的帧记一次拒绝");
    }

    /// 服务器正好在帧之间关闭、在帧中间断开，都让通道报错。
    #[tokio::test]
    async fn eof_closes_channel() {
        for cut in [0, 5] {
            let (_send, mut recv, mut server, _budget) = channel(4096, 1 << 20);
            server
                .write_all(&frame("1.2.3.4:5", b"hello")[..cut])
                .await
                .unwrap();
            drop(server);
            let e = recv.ready().await.unwrap_err();
            let kind = if cut == 0 {
                io::ErrorKind::ConnectionAborted
            } else {
                io::ErrorKind::UnexpectedEof
            };
            assert_eq!(e.kind(), kind);
        }
    }

    /// 写失败：通道坏了，ready 报错（对方一直不发，错误只能来自写）。
    #[tokio::test]
    async fn write_error_closes_channel() {
        struct BrokenWrite;
        impl AsyncRead for BrokenWrite {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for BrokenWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let (mut send, mut recv, _server, budget) = channel(4096, 1 << 20);
        recv.stream = Box::new(BrokenWrite);
        send.send_to(held(&budget, b"x"), &Address::parse("1.2.3.4:5").unwrap())
            .unwrap();
        let e = tokio::time::timeout(Duration::from_secs(5), recv.ready())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    }

    /// 最大的包（65535 字节、域名地址）两个方向都能过，额度用完还回去。
    #[tokio::test]
    async fn largest_packet() {
        let (mut send, mut recv, mut server, budget) = channel(1 << 20, 1 << 20);
        let to = Address::Domain("a".repeat(255), 9);
        let data: Vec<u8> = (0..65535u32).map(|i| i as u8).collect();
        send.send_to(held(&budget, &data), &to).unwrap();
        let expected = frame(&format!("{}:9", "a".repeat(255)), &data);
        // 下行：同一个帧原样发回来，分两段到
        server.write_all(&expected[..1000]).await.unwrap();
        let reader = async {
            let mut got = vec![0u8; expected.len()];
            server.read_exact(&mut got).await.unwrap();
            server.write_all(&expected[1000..]).await.unwrap();
            got
        };
        let (got, (back, from)) = tokio::join!(reader, next(&mut recv));
        assert!(got == expected, "上行的帧不对");
        assert!(back == data, "下行的包不对");
        assert_eq!(from, to);
        assert_eq!(budget.available(), 1 << 20);
    }

    /// 调用方的缓冲放不下：丢掉这个包，下一个照样收。
    #[tokio::test]
    async fn small_buffer_drops_packet() {
        let (_send, mut recv, mut server, _budget) = channel(4096, 1 << 20);
        let mut bytes = frame("1.2.3.4:5", &[1; 100]);
        bytes.extend(frame("1.2.3.4:5", b"ok"));
        server.write_all(&bytes).await.unwrap();
        recv.ready().await.unwrap();
        let mut small = [0u8; 10];
        assert!(recv.try_recv(&mut small).unwrap().is_none());
        let (range, _) = recv.try_recv(&mut small).unwrap().unwrap();
        assert_eq!(&small[range], b"ok");
    }

    /// 记下每次写了多少的流：前 `accept` 次写照收，之后的写都 Pending（像写满了的 socket）；
    /// 写进去的要 flush 了才算发出去。读一直 Pending。
    struct Recorder {
        accept: usize,
        writes: Arc<std::sync::Mutex<Vec<usize>>>,
        sent: Arc<std::sync::Mutex<Vec<u8>>>,
        buffered: Vec<u8>,
    }

    impl AsyncRead for Recorder {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Recorder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut writes = self.writes.lock().unwrap();
            if writes.len() >= self.accept {
                return Poll::Pending;
            }
            writes.push(buf.len());
            drop(writes);
            self.buffered.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            let buffered = std::mem::take(&mut self.buffered);
            self.sent.lock().unwrap().extend(buffered);
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 把通道的流换成 [`Recorder`]，返回它记下的每次写的长度和 flush 出去的字节。
    #[allow(clippy::type_complexity)]
    fn record(
        recv: &mut UdpRecv,
        accept: usize,
    ) -> (
        Arc<std::sync::Mutex<Vec<usize>>>,
        Arc<std::sync::Mutex<Vec<u8>>>,
    ) {
        let (writes, sent) = (Arc::default(), Arc::default());
        recv.stream = Box::new(Recorder {
            accept,
            writes: Arc::clone(&writes),
            sent: Arc::clone(&sent),
            buffered: Vec::new(),
        });
        (writes, sent)
    }

    /// 只 poll 一次 `ready`（写、读各推进一次）。
    async fn poll_once(recv: &mut UdpRecv) {
        let mut ready = recv.ready();
        poll_fn(|cx| {
            let _ = ready.as_mut().poll(cx);
            Poll::Ready(())
        })
        .await;
    }

    /// 队列里排着的帧拼起来一次写（不超过 COALESCE，拼不下的下一次写），顺序不变；
    /// 只有一个帧时直接写它。帧的预算写完才还。
    #[tokio::test]
    async fn queued_frames_are_coalesced() {
        let to = Address::parse("1.2.3.4:53").unwrap();
        let one = frame("1.2.3.4:53", &[7; 1000]).len();
        for (count, expected) in [
            (1, vec![one]),
            (10, vec![10 * one]),
            (20, vec![COALESCE / one * one, (20 - COALESCE / one) * one]),
        ] {
            let (mut send, mut recv, _server, budget) = channel(4096, 1 << 20);
            let (writes, sent) = record(&mut recv, usize::MAX);
            for i in 0..count {
                send.send_to(held(&budget, &[i as u8; 1000]), &to).unwrap();
            }
            assert!(budget.available() < 1 << 20);
            poll_once(&mut recv).await;
            assert_eq!(*writes.lock().unwrap(), expected, "{count} 个帧");
            let all: Vec<u8> = (0..count)
                .flat_map(|i| frame("1.2.3.4:53", &[i as u8; 1000]))
                .collect();
            assert!(*sent.lock().unwrap() == all, "{count} 个帧的内容和顺序");
            assert_eq!(budget.available(), 1 << 20, "写完了预算都还回来");
        }
    }

    /// 写到一半底层写满了：之前写进去的帧照样 flush 出去，不会卡在缓冲里等下一次唤醒。
    #[tokio::test]
    async fn pending_write_still_flushes() {
        let (mut send, mut recv, _server, budget) = channel(4096, 1 << 20);
        let (writes, sent) = record(&mut recv, 1);
        let to = Address::parse("1.2.3.4:53").unwrap();
        // 每个帧都超过 COALESCE 的一半，拼不到一起，一个帧写一次
        for i in 0..3 {
            send.send_to(held(&budget, &[i; 10_000]), &to).unwrap();
        }
        poll_once(&mut recv).await;
        assert_eq!(writes.lock().unwrap().len(), 1);
        assert!(
            *sent.lock().unwrap() == frame("1.2.3.4:53", &[0; 10_000]),
            "第一个帧 flush 出去了"
        );
    }

    /// 太大的包、队列满了：只丢这个包。
    #[tokio::test]
    async fn send_limits() {
        let (mut send, recv, _server, budget) = channel(4096, 1 << 20);
        let to = Address::parse("1.2.3.4:5").unwrap();
        let too_big = Held::new(&budget, &vec![0; 65536]).unwrap();
        assert_eq!(
            send.send_to(too_big, &to).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        for _ in 0..SEND_QUEUE {
            send.send_to(held(&budget, b"x"), &to).unwrap();
        }
        assert_eq!(
            send.send_to(held(&budget, b"x"), &to).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(budget.counters.channel_queue_rejects.get(), 1);
        drop(recv);
        assert_eq!(
            send.send_to(held(&budget, b"x"), &to).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(budget.counters.channel_queue_rejects.get(), 1);
    }
}
