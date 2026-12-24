use std::net::Ipv4Addr;

use etherparse::{PacketBuilder, TcpOptionElement};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::config::Config as ScepterConfig;
use crate::dial::Dialer;
use crate::inbound::tun::packet;
use crate::outbound::Runtime;
use crate::outbound::server::Via;
use crate::outbound::wireguard::fake;
use crate::session::{Address, Dial};

const LOCAL: [u8; 4] = [10, 0, 0, 2];
const REMOTE: [u8; 4] = [10, 0, 0, 1];
const MSS: u16 = 1380;
const RTT: smoltcp::time::Duration = smoltcp::time::Duration::from_millis(50);

/// 一个接口上一条连出去的连接，测试自己当远端：不经过隧道，直接读写设备的两个队列。
struct Remote {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: Queues,
    handle: SocketHandle,
    now: smoltcp::time::Instant,
    /// 本端的端口。
    port: u16,
    /// 远端的下一个序号。
    seq: u32,
}

impl Remote {
    /// 连上，保留本端的 SYN 供检查。
    fn connect(buffer: usize) -> (Remote, Vec<u8>) {
        let (mut remote, syn) = Self::start_connect(buffer);
        remote.syn_ack(&syn);
        (remote, syn)
    }

    /// 本端收发缓冲各 `buffer`，发出 SYN 后等远端应答。
    fn start_connect(buffer: usize) -> (Remote, Vec<u8>) {
        let mut device = Queues {
            rx: VecDeque::new(),
            tx: Outbox::default(),
            mtu: 1420,
        };
        let now = smoltcp::time::Instant::from_millis(0);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::from(Ipv4Addr::from(LOCAL)), 32));
        });
        let mut sockets = SocketSet::new(Vec::new());
        let mut socket = new_socket(buffer);
        socket
            .connect(
                iface.context(),
                IpEndpoint::new(IpAddress::from(Ipv4Addr::from(REMOTE)), 80),
                IpListenEndpoint {
                    addr: Some(IpAddress::from(Ipv4Addr::from(LOCAL))),
                    port: 40000,
                },
            )
            .unwrap();
        let handle = sockets.add(socket);
        let mut remote = Remote {
            iface,
            sockets,
            device,
            handle,
            now,
            port: 40000,
            seq: 7000,
        };
        let syn = remote.poll().pop().expect("SYN");
        let p = packet::parse(&syn).unwrap();
        assert!(p.is_pure_syn(&syn));
        (remote, syn)
    }

    /// 通告约 16 MiB 的窗口，远大于本端的发送缓冲。
    fn syn_ack(&mut self, syn: &[u8]) {
        let mut syn_ack = Vec::new();
        PacketBuilder::ipv4(REMOTE, LOCAL, 64)
            .tcp(80, self.port, self.seq, 65535)
            .syn()
            .ack(packet::parse(syn).unwrap().tcp_next_seq(syn))
            .options(&[
                TcpOptionElement::MaximumSegmentSize(MSS),
                TcpOptionElement::WindowScale(8),
            ])
            .unwrap()
            .write(&mut syn_ack, &[])
            .unwrap();
        self.seq += 1;
        self.device.rx.push_back(syn_ack);
        self.poll();
        assert_eq!(self.socket().state(), tcp::State::Established);
    }

    fn socket(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(self.handle)
    }

    /// 推一次接口，返回本端发出的包。
    fn poll(&mut self) -> Vec<Vec<u8>> {
        self.iface
            .poll(self.now, &mut self.device, &mut self.sockets);
        let sent = self.device.tx.packets().map(<[u8]>::to_vec).collect();
        self.device.tx.clear();
        sent
    }

    /// 远端确认到 `ack`。
    fn ack(&mut self, ack: u32) {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(REMOTE, LOCAL, 64)
            .tcp(80, self.port, self.seq, 65535)
            .ack(ack)
            .write(&mut packet, &[])
            .unwrap();
        self.device.rx.push_back(packet);
    }

    /// 发完窗口允许的所有数据，设备队列满了就接着推。
    fn flight(&mut self) -> Vec<(u32, usize)> {
        let mut sent = Vec::new();
        loop {
            let more = segments(&self.poll());
            if more.is_empty() {
                assert!(!sent.is_empty(), "这一轮没有发数据");
                return sent;
            }
            sent.extend(more);
        }
    }

    /// 一个 RTT 后确认整轮数据。
    fn ack_flight(&mut self, sent: &[(u32, usize)]) {
        let &(seq, len) = sent.last().unwrap();
        self.now += RTT;
        self.ack(seq.wrapping_add(u32::try_from(len).unwrap()));
    }

    /// 一轮只确认一次，记下每轮发出的字节数。
    fn upload(&mut self, bytes: usize) -> Vec<usize> {
        assert_eq!(self.socket().send_slice(&vec![7; bytes]).unwrap(), bytes);
        let mut flights = Vec::new();
        let mut total = 0;
        while total < bytes {
            let sent = self.flight();
            let flight = sent.iter().map(|s| s.1).sum::<usize>();
            total += flight;
            flights.push(flight);
            self.ack_flight(&sent);
        }
        assert_eq!(total, bytes);
        flights
    }
}

/// 发出的数据段：（起始序号，载荷长度）。
fn segments(packets: &[Vec<u8>]) -> Vec<(u32, usize)> {
    packets
        .iter()
        .filter_map(|packet| {
            let p = packet::parse(packet)?;
            let len = p.tcp_payload_len(packet);
            (len > 0).then(|| (p.tcp_seq(packet), len))
        })
        .collect()
}

/// 收发缓冲按栈里的 socket 数分档：前几个给最大的，之后每翻一倍减半，不小于最小的。
#[test]
fn buffer_size_tiers() {
    let max = 1 << 20;
    let sizes: Vec<usize> = [0, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 1000]
        .into_iter()
        .map(|n| buffer_size(n, max) >> 10)
        .collect();
    assert_eq!(
        sizes,
        [1024, 1024, 512, 512, 256, 256, 128, 128, 64, 64, 32, 32]
    );
    assert_eq!(buffer_size(0, MIN_BUFFER / 2), MIN_BUFFER, "不小于最小的");
    assert_eq!(buffer_size(usize::MAX, max), MIN_BUFFER);
}

/// 几条连接同时建（数 socket 和加进协议栈之间别的也在建）：正在建的也算进去，拿到最大缓冲的不超过
/// [`FULL_SIZE_SOCKETS`] 个，后面的照样按档减半；加进协议栈或者放弃之后不再算。
#[tokio::test]
async fn concurrent_sockets_share_tiers() {
    let (wg, _tunnel) = endpoint("127.0.0.1:9".parse().unwrap());
    let (stack, driver) = Stack::start(&wg, Run::ended());
    let max = wg.tcp_buffer();
    let creating = || stack.creating.load(std::sync::atomic::Ordering::Relaxed);
    // 都在建、一个也还没加进协议栈
    let building: Vec<_> = (0..FULL_SIZE_SOCKETS * 2)
        .map(|_| stack.new_socket())
        .collect();
    let sizes: Vec<usize> = building
        .iter()
        .map(|(socket, _)| socket.recv_capacity())
        .collect();
    let full = FULL_SIZE_SOCKETS;
    assert_eq!(sizes[..full], vec![max; full], "前几个给最大的");
    assert_eq!(sizes[full..], vec![max / 2; full], "后面的减半");
    drop(building);
    assert_eq!(creating(), 0, "放弃了不再算");
    // 加进协议栈了：算在栈里，不再算正在建的；建失败了也不算
    let local: IpAddr = "10.77.0.2".parse().unwrap();
    let listener = stack.listen(&wg, local, 8080).unwrap();
    assert!(stack.listen(&wg, local, 0).is_err());
    assert_eq!(creating(), 0);
    assert_eq!(stack.lock().sockets.iter().count(), 1);
    drop(listener);
    driver.abort();
}

/// 缓冲大于 64 KiB 时窗口缩放生效：SYN 带上缩放因子，连上后通告的窗口按缩放算是整个接收缓冲。
#[test]
fn large_buffer_scales_window() {
    let buffer = 1 << 20;
    let (mut remote, syn) = Remote::connect(buffer);
    let headers = etherparse::PacketHeaders::from_ip_slice(&syn).unwrap();
    let Some(etherparse::TransportHeader::Tcp(tcp)) = headers.transport else {
        panic!("不是 TCP")
    };
    let shift = tcp
        .options_iterator()
        .find_map(|o| match o {
            Ok(TcpOptionElement::WindowScale(shift)) => Some(shift),
            _ => None,
        })
        .expect("SYN 要带窗口缩放");
    // 远端发一段数据，本端的确认里带着窗口
    let mut data = Vec::new();
    PacketBuilder::ipv4(REMOTE, LOCAL, 64)
        .tcp(80, remote.port, remote.seq, 65535)
        .ack(packet::parse(&syn).unwrap().tcp_next_seq(&syn))
        .write(&mut data, &[1u8; 1000])
        .unwrap();
    remote.device.rx.push_back(data);
    remote.poll();
    // 确认延迟了一下（ack_delay）
    remote.now += smoltcp::time::Duration::from_millis(10);
    let ack = remote.poll().pop().expect("确认");
    let headers = etherparse::PacketHeaders::from_ip_slice(&ack).unwrap();
    let Some(etherparse::TransportHeader::Tcp(tcp)) = headers.transport else {
        panic!("不是 TCP")
    };
    let window = usize::from(tcp.window_size) << shift;
    assert!(
        window > buffer - (64 << 10) && window <= buffer,
        "通告的窗口 {window}，缓冲 {buffer}"
    );
}

/// 发送队列：包一个接一个放进同一块缓冲，取出来还是一个个的；清空后缓冲留着复用，突发长大的缩回去。
#[test]
fn outbox_reuses_one_buffer() {
    let mut outbox = Outbox::default();
    outbox.push(3, |b| b.copy_from_slice(b"abc"));
    outbox.push(0, |_| ());
    assert_eq!(
        outbox.push(2, |b| {
            b.copy_from_slice(b"de");
            7
        }),
        7
    );
    let packets: Vec<&[u8]> = outbox.packets().collect();
    assert_eq!(packets, [&b"abc"[..], b"", b"de"]);
    assert_eq!(outbox.len(), 3);
    outbox.clear();
    assert_eq!(outbox.packets().count(), 0);
    assert!(outbox.data.capacity() >= 5, "小的缓冲留着");
    for _ in 0..100 {
        outbox.push(1400, |_| ());
    }
    outbox.clear();
    assert!(outbox.data.capacity() <= OUTBOX_KEEP, "突发长大的缩回去");
}

/// 拥塞控制限住在途量：对端通告的窗口很大、发送缓冲是满的，对端不确认时只发初始拥塞窗口（十段）那么多，
/// 等到重传计时器之前不再多发，不是一下子把缓冲全灌出去。
#[test]
fn congestion_window_bounds_flight() {
    let (mut remote, _) = Remote::connect(MIN_BUFFER);
    let data = vec![7u8; MIN_BUFFER];
    assert_eq!(remote.socket().send_slice(&data).unwrap(), MIN_BUFFER);
    let flight: usize = segments(&remote.poll()).iter().map(|s| s.1).sum();
    assert_eq!(flight, 10 * usize::from(MSS), "初始窗口十段（RFC 6928）");
    // 没到重传时间，也没有确认：不多发
    remote.now += smoltcp::time::Duration::from_millis(200);
    assert!(segments(&remote.poll()).is_empty(), "没有确认时不能再发");
}

/// 每轮只确认一次时，慢启动从十段起每轮翻倍。和原来的固定 32 KiB 窗口比较上传轮数。
#[test]
fn coalesced_acks_double_flight() {
    let (mut remote, _) = Remote::connect(1 << 20);
    let flights = remote.upload(1 << 20);
    assert_eq!(flights[0], 10 * usize::from(MSS), "初始窗口十段");
    // 最后一轮发的是剩下的数据；之前每轮翻倍
    for (i, pair) in flights[..flights.len() - 1].windows(2).enumerate() {
        assert_eq!(pair[1], 2 * pair[0], "第 {} 轮：{flights:?}", i + 2);
    }
    let rounds = |size: usize| {
        let mut sum = 0;
        1 + flights
            .iter()
            .position(|f| {
                sum += f;
                sum >= size
            })
            .unwrap()
    };
    let fixed = |size: usize| size.div_ceil(MIN_BUFFER);
    for size in [100_000, 350_000, 1 << 20] {
        assert!(
            rounds(size) <= fixed(size),
            "{size} 字节要 {} 轮，固定 32 KiB 窗口 {} 轮",
            rounds(size),
            fixed(size)
        );
    }
    for size in [16 << 10, 32 << 10, 64 << 10] {
        assert!(rounds(size) <= fixed(size) + 1, "{size} 字节");
    }
    assert_eq!((rounds(1 << 20), fixed(1 << 20)), (7, 32));
}

/// 第三轮丢第一段，快速重传后比较逐段确认和整轮确认时的发送量。
#[test]
fn coalesced_acks_after_loss() {
    let mss = usize::from(MSS);
    let recover = |coalesce: bool| {
        let (mut remote, _) = Remote::connect(2 << 20);
        let data = vec![7; 2 << 20];
        assert_eq!(remote.socket().send_slice(&data).unwrap(), data.len());
        for n in [10, 20] {
            let sent = remote.flight();
            assert_eq!(sent.len(), n);
            remote.ack_flight(&sent);
        }
        let sent = remote.flight();
        assert_eq!(sent.len(), 40);
        // 其余段到了，远端连回三个重复确认。补齐缺口后一次确认全部。
        remote.now += RTT;
        for _ in 0..3 {
            remote.ack(sent[0].0);
        }
        assert_eq!(remote.flight(), [sent[0]], "只重传丢的那一段");
        remote.ack_flight(&sent);

        // 退出快速恢复时的窗口和随后 23 轮的窗口。
        let mut flights = [0; 24];
        for bytes in &mut flights {
            let sent = remote.flight();
            *bytes = sent.iter().map(|s| s.1).sum();
            if coalesce {
                remote.ack_flight(&sent);
            } else {
                remote.now += RTT;
                for (seq, len) in sent {
                    remote.ack(seq.wrapping_add(u32::try_from(len).unwrap()));
                }
            }
        }
        assert_eq!(flights[0], 28 * mss, "丢包后窗口降到七成");
        assert!(flights[23] >= 40 * mss, "23 轮内恢复到丢包前的窗口");
        flights
    };
    let per_segment = recover(false);
    let per_flight = recover(true);
    for (i, (a, b)) in per_segment.into_iter().zip(per_flight).enumerate() {
        assert!(
            a.abs_diff(b) < mss,
            "第 {i} 轮逐段确认发 {a}，合并确认发 {b}"
        );
    }
}

/// 握手等到 SYN 重传才回包，数据从一段起步，合并确认时仍能每轮翻倍。
#[test]
fn coalesced_acks_after_syn_retransmit() {
    let (mut remote, syn) = Remote::start_connect(1 << 20);
    remote.now += smoltcp::time::Duration::from_secs(1);
    let retry = remote.poll().pop().expect("重传 SYN");
    let p = packet::parse(&retry).unwrap();
    assert!(p.is_pure_syn(&retry));
    assert_eq!(
        p.tcp_seq(&retry),
        packet::parse(&syn).unwrap().tcp_seq(&syn)
    );
    remote.now += RTT;
    remote.syn_ack(&retry);

    let flights = remote.upload(1 << 20);
    assert_eq!(flights.len(), 10, "1 MiB 上传的轮数");
    for (i, &flight) in flights[..9].iter().enumerate() {
        assert_eq!(flight, usize::from(MSS) << i, "第 {} 轮", i + 1);
    }
}

/// 端点（假的对端在 `peer`）。
fn endpoint(peer: SocketAddr) -> (Arc<WireGuard>, Arc<crate::tunnel::Tunnel>) {
    endpoint_with(peer, &crate::config::LimitsConfig::default())
}

fn endpoint_with(
    peer: SocketAddr,
    limits: &crate::config::LimitsConfig,
) -> (Arc<WireGuard>, Arc<crate::tunnel::Tunnel>) {
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{}route: {{ final: wg }}",
        fake::endpoint(peer)
    );
    let config = ScepterConfig::parse(&text).unwrap();
    let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
    let wg = WireGuard::new(
        match &config.endpoints[0] {
            crate::config::EndpointConfig::Wireguard(c) => c,
        },
        tunnel.dns(),
        &Dialer::default(),
        limits,
        &Arc::new(crate::dial::ByteBudget::new(1 << 20)),
    )
    .unwrap();
    (Arc::new(wg), tunnel)
}

/// 隧道另一头的 TCP 服务端（10.77.0.9:80）：假的对端解出内层包交给自己的 smoltcp 接口，收到什么回什么。
async fn echo_server(mut peer: fake::Peer) {
    let mut device = Queues {
        rx: VecDeque::new(),
        tx: Outbox::default(),
        mtu: 1420,
    };
    let epoch = Instant::now();
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, since(epoch));
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::from(Ipv4Addr::new(10, 77, 0, 9)),
            24,
        ));
    });
    let mut sockets = SocketSet::new(Vec::new());
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 256 << 10]),
        tcp::SocketBuffer::new(vec![0; 256 << 10]),
    );
    socket.listen(80).unwrap();
    let handle = sockets.add(socket);
    let mut chunk = vec![0u8; 64 << 10];
    loop {
        iface.poll(since(epoch), &mut device, &mut sockets);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        while socket.can_recv() && socket.send_capacity() > socket.send_queue() {
            let room = socket.send_capacity() - socket.send_queue();
            let len = room.min(chunk.len());
            let n = socket.recv_slice(&mut chunk[..len]).unwrap();
            assert_eq!(socket.send_slice(&chunk[..n]).unwrap(), n);
        }
        iface.poll(since(epoch), &mut device, &mut sockets);
        let sent: Vec<Vec<u8>> = device.tx.packets().map(<[u8]>::to_vec).collect();
        device.tx.clear();
        for packet in sent {
            peer.send(&packet).await;
        }
        let delay = iface
            .poll_delay(since(epoch), &sockets)
            .map_or(Duration::from_secs(1), |d| {
                Duration::from_micros(d.total_micros())
            });
        tokio::select! {
            packet = peer.recv() => device.rx.push_back(packet),
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// 协议栈的时间跟着单调时钟走（这里是 tokio 的虚拟时间），不读系统墙上时间：隧道没在运行，SYN 都发不出去，
/// 虚拟时间过了 [`SOCKET_TIMEOUT`] 连接按超时放弃。按墙上时间计时的话虚拟时间怎么推进都等不到超时。
/// 全程不碰网络，虚拟时间只由计时器推进。
#[tokio::test(start_paused = true)]
async fn stack_clock_is_monotonic() {
    let (wg, _tunnel) = endpoint("127.0.0.1:9".parse().unwrap());
    let (stack, driver) = Stack::start(&wg, Run::ended());
    let start = Instant::now();
    let connected = tokio::time::timeout(
        SOCKET_TIMEOUT * 2,
        stack.connect(&wg, "10.77.0.9:80".parse().unwrap()),
    )
    .await
    .expect("协议栈的时间没跟着走：一直没超时");
    assert!(connected.is_err());
    assert!(start.elapsed() >= SOCKET_TIMEOUT, "超时之前就放弃了");
    driver.abort();
}

/// 空闲时驱动不定时醒：栈里没有要计时的 socket、也没有在关的连接时一直睡（虚拟时间过一小时也不推），
/// 有连接读写、关掉连接时才推。
#[tokio::test(start_paused = true)]
async fn idle_driver_sleeps() {
    let (wg, _tunnel) = endpoint("127.0.0.1:9".parse().unwrap());
    let (stack, driver) = Stack::start(&wg, Run::ended());
    let polls = || stack.polls.load(std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(10)).await;
    let before = polls();
    assert!(before >= 1, "驱动推过第一次");
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(polls(), before, "没有 socket 时醒了");
    // 关掉一个监听的 socket：驱动被叫醒、删掉它，之后又一直睡
    let local: IpAddr = "10.77.0.2".parse().unwrap();
    drop(stack.listen(&wg, local, 8080).unwrap());
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(polls() > before);
    assert!(stack.lock().closing.is_empty());
    assert_eq!(stack.lock().sockets.iter().count(), 0);
    let before = polls();
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(polls(), before, "关完之后醒了");
    driver.abort();
}

/// 在关的连接有硬上限：驱动来不及推的时候一连 drop 很多条（正常关的、RST 的都算）也不超，
/// 满了最早开始关的那条直接删掉、缓冲还回去；被挤掉的连接的端口还登记 [`CLOSE_WAIT`]，之后由驱动还给端点。
#[tokio::test]
async fn closing_is_capped() {
    let limits = crate::config::LimitsConfig {
        tcp_connections: 64,
        ..Default::default()
    };
    let (wg, _tunnel) = endpoint_with("127.0.0.1:9".parse().unwrap(), &limits);
    let max = wg.tcp_closing();
    assert_eq!(max, 16);
    let (stack, driver) = Stack::start(&wg, Run::ended());
    // 一条连出去的连接：没有对端，连接的 future 停在握手上，丢掉它就是 drop 了一条占着端口的连接
    let remote: SocketAddr = "10.77.0.9:80".parse().unwrap();
    let mut connecting = Box::pin(stack.connect(&wg, remote));
    assert!(futures_util::poll!(connecting.as_mut()).is_pending());
    let port = stack.lock().ports.values().copied().next().unwrap();
    assert!(wg.tcp_registered(port));
    drop(connecting);
    // 下面这段同步代码里驱动没机会推：drop 的连接都留在表里，只能靠上限挤掉
    let local: IpAddr = "10.77.0.2".parse().unwrap();
    let listeners: Vec<WgStream> = (0..max * 2)
        .map(|_| stack.listen(&wg, local, 8080).unwrap())
        .collect();
    let mut listeners = listeners.into_iter();
    for stream in listeners.by_ref().take(max) {
        drop(stream);
    }
    for stream in listeners {
        stream.reset();
    }
    {
        let inner = stack.lock();
        assert_eq!(inner.closing.len(), max, "在关的不超过上限");
        assert_eq!(inner.sockets.iter().count(), max, "挤掉的 socket 删掉了");
        let evicted: Vec<u16> = inner.evicted.iter().map(|&(_, port)| port).collect();
        assert_eq!(evicted, [port], "最早的那条被挤掉");
    }
    // 之后用虚拟时间（前面不能用：挤掉的是开始关得最早的，虚拟时间停着时大家开始关的时间都一样）。
    // 驱动推过了，端口还登记着：对端这期间发来的包还交给协议栈（见 evicted_connection_answers_rst）
    tokio::time::pause();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(stack.lock().closing.is_empty(), "别的都关完了");
    assert!(wg.tcp_registered(port), "被挤掉的连接的端口还登记着");
    // 过了 CLOSE_WAIT，驱动醒来还端口
    tokio::time::sleep(CLOSE_WAIT).await;
    assert!(stack.lock().evicted.is_empty());
    assert!(!wg.tcp_registered(port), "端口还给端点了");
    driver.abort();
}

/// 被挤掉的在关连接：FIN 都还没发出去，对端以为连接还开着，接着发来的数据交到协议栈、收到 RST，
/// 不在分派时被悄悄丢掉（那样对端只能等自己重传到超时）。
#[tokio::test]
async fn evicted_connection_answers_rst() {
    let limits = crate::config::LimitsConfig {
        tcp_connections: 64,
        ..Default::default()
    };
    let mut peer = fake::Peer::new().await;
    let (wg, tunnel) = endpoint_with(peer.addr(), &limits);
    let max = wg.tcp_closing();
    let connecting = tokio::spawn({
        let (wg, dns) = (wg.clone(), tunnel.dns_arc().clone());
        async move {
            let dst = Address::parse("10.77.0.9:80").unwrap();
            let dial = Dial {
                dst: &dst,
                inbound: None,
                resolved: None,
            };
            wg.connect_tcp(Via::Local, dial, &dns).await
        }
    });
    // 测试自己当隧道那头的服务端：回 SYN-ACK
    let syn = tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .unwrap();
    let p = packet::parse(&syn).unwrap();
    assert!(p.is_pure_syn(&syn));
    let (local, remote) = (p.src, p.dst);
    let our_next = p.tcp_next_seq(&syn);
    let mut syn_ack = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .tcp(remote.port(), local.port(), 5000, 65535)
        .syn()
        .ack(our_next)
        .options(&[TcpOptionElement::MaximumSegmentSize(MSS)])
        .unwrap()
        .write(&mut syn_ack, &[])
        .unwrap();
    peer.send(&syn_ack).await;
    let stream = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // 同步地关掉这条连接、再关 max 条监听的：驱动没机会推，它的 FIN 没发出去就被挤掉
    let stack = wg.stack().unwrap();
    drop(stream);
    let listeners: Vec<WgStream> = (0..max)
        .map(|_| stack.listen(&wg, local.ip(), 8080).unwrap())
        .collect();
    drop(listeners);
    assert!(stack.lock().evicted.iter().any(|&(_, p)| p == local.port()));
    // 驱动推过、处理完挤掉的连接之后，对端才发来数据
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut data = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .tcp(remote.port(), local.port(), 5001, 65535)
        .ack(our_next)
        .write(&mut data, b"late")
        .unwrap();
    peer.send(&data).await;
    let rst = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let reply = peer.recv().await;
            let r = packet::parse(&reply).unwrap();
            assert_eq!((r.src, r.dst), (local, remote));
            assert_eq!(r.tcp_flags(&reply) & 0x01, 0, "FIN 没发出去就被挤掉了");
            if r.is_rst(&reply) {
                return r.tcp_seq(&reply);
            }
        }
    })
    .await
    .expect("对端发来的包要收到 RST");
    assert_eq!(rst, our_next, "RST 的序号是对端确认到的位置，对端会认");
    for task in wg.shutdown() {
        let _ = task.await;
    }
}

/// 驱动退出（换网、停止）时在关的连接直接从协议栈删掉：它们没有 WgStream 了、也不会再有驱动来推，
/// 栈本身却可能还被拿着一阵。还开着的只中止，WgStream 丢掉时才删。
#[tokio::test]
async fn stopped_stack_frees_closing_sockets() {
    let (wg, _tunnel) = endpoint("127.0.0.1:9".parse().unwrap());
    let (stack, driver) = Stack::start(&wg, Run::ended());
    let local: IpAddr = "10.77.0.2".parse().unwrap();
    let open = stack.listen(&wg, local, 8080).unwrap();
    drop(stack.listen(&wg, local, 8080).unwrap());
    assert_eq!(stack.lock().closing.len(), 1);
    // 驱动一次没推过（这段同步代码里它没机会跑）就被取消
    driver.abort();
    let _ = driver.await;
    assert!(stack.is_dead());
    {
        let inner = stack.lock();
        assert!(inner.closing.is_empty(), "在关的删掉了");
        assert_eq!(inner.sockets.iter().count(), 1, "只剩还有 WgStream 的那条");
    }
    drop(open);
    assert_eq!(stack.lock().sockets.iter().count(), 0);
}

/// 经隧道往返 1 MiB：用户态栈的收发、窗口、拥塞控制、驱动整条路径都要对，数据一个字节不差。
#[tokio::test]
async fn bulk_echo_through_tunnel() {
    let peer = fake::Peer::new().await;
    let (wg, tunnel) = endpoint(peer.addr());
    let server = tokio::spawn(echo_server(peer));
    let dst = Address::parse("10.77.0.9:80").unwrap();
    let dial = Dial {
        dst: &dst,
        inbound: None,
        resolved: None,
    };
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        wg.connect_tcp(Via::Local, dial, tunnel.dns()),
    )
    .await
    .unwrap()
    .unwrap();
    let data: Vec<u8> = (0..1u32 << 20).map(|i| (i ^ (i >> 9)) as u8).collect();
    let (mut read, mut write) = tokio::io::split(stream);
    let sending = async {
        write.write_all(&data).await.unwrap();
        write
    };
    let receiving = async {
        let mut back = vec![0u8; data.len()];
        read.read_exact(&mut back).await.unwrap();
        back
    };
    let (write, back) = tokio::time::timeout(
        Duration::from_secs(60),
        futures_util::future::join(sending, receiving),
    )
    .await
    .expect("1 MiB 往返没在时限内完成");
    assert!(back == data, "回来的数据不对");
    drop(read.unsplit(write));
    server.abort();
    for task in wg.shutdown() {
        let _ = task.await;
    }
}
