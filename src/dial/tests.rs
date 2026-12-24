use super::*;

/// 一次最多收 READ_BATCH 个，剩下的下次收；没有包时马上返回。
#[tokio::test]
async fn drain_udp_is_bounded() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let extra = 8;
    for i in 0..READ_BATCH + extra {
        peer.send_to(&[i as u8], socket.local_addr().unwrap())
            .unwrap();
    }
    let mut got = Vec::new();
    socket.readable().await.unwrap();
    let first = drain_udp(&socket, READ_BATCH, |data, _| got.push(data[0])).unwrap();
    assert_eq!(first, READ_BATCH);
    let mut rest = 0;
    while got.len() < READ_BATCH + extra {
        socket.readable().await.unwrap();
        rest += drain_udp(&socket, READ_BATCH, |data, _| got.push(data[0])).unwrap();
    }
    assert_eq!(rest, extra);
    assert_eq!(got, (0..(READ_BATCH + extra) as u8).collect::<Vec<_>>());
    assert_eq!(
        drain_udp(&socket, READ_BATCH, |_, _| unreachable!()).unwrap(),
        0
    );
}

/// 内核建的 UDP socket（双栈的、连接的）都能发最大的包：Apple 上默认的发送缓冲只有 9216 字节，
/// 更大的包 sendto 直接报 EMSGSIZE。
#[tokio::test]
async fn udp_sockets_send_large_packets() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = peer.local_addr().unwrap();
    let dialer = Dialer::default();
    let (unconnected, dual_stack) = dialer.udp_unconnected(None).await.unwrap();
    let to = match dual_stack {
        true => SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), addr.port()),
        false => addr,
    };
    let connected = dialer.udp(addr).await.unwrap();
    let mut buf = vec![0u8; MAX_PACKET];
    // IPv4 的 UDP 载荷最多 65507 字节
    for len in [20_000, 65_507] {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        udp_send_now(&unconnected, &data, Some(to)).unwrap();
        udp_send_now(&connected, &data, None).unwrap();
        for _ in 0..2 {
            let (n, _) = peer.recv_from(&mut buf).await.unwrap();
            assert!(buf[..n] == data[..], "收到 {n} 字节");
        }
    }
}

/// 断开 connect 过的 UDP socket 之后，它又能发往、收到任何地址，也能再 connect。
/// Linux 上断开会换本地端口，所以先发包，对方回到它看到的地址。
#[tokio::test]
async fn udp_disconnect_dissolves() {
    let (a, b) = (
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    );
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    let socket = Dialer::default().udp(a_addr).await.unwrap();
    udp_disconnect(&socket, false);
    assert_eq!(
        socket.peer_addr().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    udp_send_now(&socket, b"x", Some(b_addr)).unwrap();
    let mut buf = [0u8; 4];
    let (_, seen) = b.recv_from(&mut buf).await.unwrap();
    b.send_to(b"y", seen).await.unwrap();
    let (_, from) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(from, b_addr);
    socket.connect(a_addr).await.unwrap();
    udp_send_now(&socket, b"z", None).unwrap();
    assert_eq!(a.recv(&mut buf).await.unwrap(), 1);
}

/// 认得出之前的包引起的 ICMP 错误；别的错误（可能一直报下去）不认。
#[test]
fn icmp_errors() {
    use io::ErrorKind::*;
    for kind in [
        ConnectionRefused,
        ConnectionReset,
        HostUnreachable,
        NetworkUnreachable,
    ] {
        assert!(udp_icmp_error(&kind.into()), "{kind:?}");
    }
    for kind in [WouldBlock, NotConnected, PermissionDenied, Other] {
        assert!(!udp_icmp_error(&kind.into()), "{kind:?}");
    }
    #[cfg(unix)]
    {
        let code = |c| io::Error::from_raw_os_error(c);
        for c in [libc::EMSGSIZE, libc::EHOSTDOWN, libc::EACCES, libc::EPROTO] {
            assert!(udp_icmp_error(&code(c)), "{c}");
        }
        for c in [libc::EPERM, libc::ENOBUFS, libc::EBADF, libc::ENOTCONN] {
            assert!(!udp_icmp_error(&code(c)), "{c}");
        }
    }
}

/// 认得出连过去就是连回自己入站的地址：具体 IP 要相同（IPv4 映射的 IPv6 也算），
/// 通配地址的监听认本机的地址；端口不同、别人的地址、端口写 0 的监听都不算。
#[test]
fn own_listeners() {
    let a = |s: &str| s.parse::<SocketAddr>().unwrap();
    let dialer = Dialer::default().listening([
        a("127.0.0.1:1053"),
        a("0.0.0.0:2053"),
        a("[::]:3053"),
        a("0.0.0.0:0"),
    ]);
    assert!(dialer.own_listener(a("127.0.0.1:1053")));
    assert!(
        dialer.own_listener(a("[::ffff:127.0.0.1]:1053")),
        "IPv4 映射的地址"
    );
    assert!(
        dialer.own_listener(a("0.0.0.0:1053")),
        "未指定的地址就是本机"
    );
    assert!(
        !dialer.own_listener(a("127.0.0.2:1053")),
        "监听的是具体的 IP"
    );
    assert!(!dialer.own_listener(a("127.0.0.1:1054")), "端口不同");
    assert!(
        dialer.own_listener(a("127.0.0.1:2053")),
        "通配地址的监听，环回"
    );
    assert!(
        !dialer.own_listener(a("[::1]:2053")),
        "IPv4 的通配地址不收 IPv6"
    );
    assert!(!dialer.own_listener(a("192.0.2.1:2053")), "别人的地址");
    assert!(dialer.own_listener(a("[::1]:3053")));
    assert!(
        dialer.own_listener(a("127.0.0.1:3053")),
        "IPv6 的通配地址双栈，也收 IPv4"
    );
    assert!(
        !dialer.own_listener(a("127.0.0.1:0")),
        "端口写 0 的监听不知道实际端口"
    );
    // 本机网卡上的地址（有默认路由时才找得到）
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    if probe.connect("192.0.2.1:9").is_ok()
        && let Ok(local) = probe.local_addr()
        && !local.ip().is_unspecified()
    {
        assert!(
            dialer.own_listener(SocketAddr::new(local.ip(), 2053)),
            "{local}"
        );
        assert!(
            !dialer.own_listener(SocketAddr::new(local.ip(), 1053)),
            "{local}"
        );
    }
    assert!(!Dialer::default().own_listener(a("127.0.0.1:1053")));
}

/// 拿多少还多少：不够时拿不到也不扣；分出去、并回来的额度各自还对数；空的额度也能拿。
#[test]
fn byte_budget_accounting() {
    let rejected = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let count = rejected.clone();
    let budget = Arc::new(ByteBudget::with_rejection(100, move || {
        count.fetch_add(1, Ordering::Relaxed);
    }));
    let mut a = budget.try_take(60).unwrap();
    assert!(budget.try_take(41).is_none(), "不够");
    assert_eq!(budget.available(), 40);
    let empty = budget.try_take(0).unwrap();
    assert_eq!(empty.bytes(), 0);
    let b = budget.try_take(40).unwrap();
    assert_eq!(budget.available(), 0);

    let part = a.split(25).unwrap();
    assert!(a.split(36).is_none(), "不够分");
    assert_eq!((a.bytes(), part.bytes()), (35, 25));
    drop(part);
    assert_eq!(budget.available(), 25);
    a.merge(b);
    assert_eq!(a.bytes(), 75);
    drop((a, empty));
    assert_eq!(budget.available(), 100);
    assert_eq!(rejected.load(Ordering::Relaxed), 1);
    assert!(budget.hold(b"x").is_none());
    assert_eq!(rejected.load(Ordering::Relaxed), 2);
}

/// 很多线程同时拿、还，最后一个字节不多不少：拿不到的不扣，还的不丢。
#[test]
fn byte_budget_concurrent() {
    let total = 1000;
    let budget = Arc::new(ByteBudget::new(total));
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let mut held = Vec::new();
                for n in 0..20_000 {
                    if let Some(permit) = budget.try_take(1 + (i + n) % 97) {
                        held.push(permit);
                    }
                    if held.len() > 4 {
                        held.swap_remove(n % held.len());
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(budget.available(), total);
}

/// 预算按数据算（小包最少 MIN_PACKET_CHARGE），空位不算；加包头不挪数据，空位不够时也对。
#[test]
fn held_prepend() {
    let budget = Arc::new(ByteBudget::new(MIN_PACKET_CHARGE + 6));
    let mut held = Held::with_headroom(&budget, b"data", 4).unwrap();
    assert_eq!(budget.available(), 6);
    held.prepend(b"hd");
    assert_eq!(held.data(), b"hddata");
    held.prepend(b"xyz");
    assert_eq!(held.data(), b"xyzhddata");
    assert!(Held::new(&budget, &[0; 7]).is_none(), "超出预算");
    drop(held);
    assert_eq!(budget.available(), MIN_PACKET_CHARGE + 6);
}

/// 原包包头存在空位里、不算预算；放不下就不存；加了代理协议的包头（原地或者挪数据）后就没有了，
/// 数据只有包头和载荷。
#[test]
fn held_quote() {
    let budget = Arc::new(ByteBudget::new(MIN_PACKET_CHARGE + 96));
    let mut held = Held::with_headroom(&budget, b"data", 8).unwrap();
    assert_eq!(held.quote(), None);
    assert!(!held.set_quote(&[1; 9]), "空位放不下");
    assert!(held.set_quote(&[1, 2, 3]));
    assert_eq!(held.quote(), Some(&[1, 2, 3][..]));
    assert_eq!(held.data(), b"data");
    assert_eq!(budget.available(), 96, "包头不算预算");
    held.prepend(b"hd");
    assert_eq!(held.quote(), None, "原地加包头后就没有了");
    assert_eq!(held.data(), b"hddata");

    drop(held);
    let mut held = Held::with_headroom(&budget, b"data", 4).unwrap();
    assert!(held.set_quote(&[1; 4]));
    held.prepend(b"longhead");
    assert_eq!(held.quote(), None, "挪数据后也没有了");
    assert_eq!(held.data(), b"longheaddata");
    drop(held);
    assert_eq!(budget.available(), MIN_PACKET_CHARGE + 96);
}

#[test]
fn interleave_families() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let input = vec![ip("::1"), ip("::2"), ip("::3"), ip("1.1.1.1")];
    let expected = vec![ip("::1"), ip("1.1.1.1"), ip("::2"), ip("::3")];
    assert_eq!(interleave(&input), expected);
    assert_eq!(interleave(&[]), Vec::<IpAddr>::new());
}

/// 假的连接：连 `ip` 时怎么样。Ok、Err 都在给定的毫秒后出结果，None 是一直连不上（黑洞）。
fn fake(plan: &[(IpAddr, Option<Result<u64, u64>>)], addr: SocketAddr) -> FakeConnect {
    let outcome = plan.iter().find(|(ip, _)| *ip == addr.ip()).unwrap().1;
    Box::pin(async move {
        match outcome {
            None => std::future::pending().await,
            Some(Ok(ms)) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(addr)
            }
            Some(Err(ms)) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Err(io::ErrorKind::ConnectionRefused.into())
            }
        }
    })
}

type FakeConnect = Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>>;

/// RFC 8305：下一个尝试在上一个开始后 ATTEMPT_DELAY 开始，晚到的解析结果不让它重新计时；
/// 某个尝试失败了，下一个马上开始，不管还有没有别的在连。
#[tokio::test(start_paused = true)]
async fn attempt_timing() {
    let v6 = |n| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, n]);
    let v4 = |n| IpAddr::from([192, 0, 2, n]);
    let ms = Duration::from_millis;

    // IPv6 是黑洞，A 记录 200ms 时才到：IPv4 在 250ms 开始，不是 450ms
    let plan = [(v6(1), None), (v4(1), Some(Ok(0)))];
    let late: Late = Box::pin(async move {
        tokio::time::sleep(ms(200)).await;
        vec![v4(1)]
    });
    let start = tokio::time::Instant::now();
    let got = race(&[v6(1)], Some(late), 443, |a| fake(&plan, a)).await;
    assert_eq!(got.unwrap().ip(), v4(1));
    assert_eq!(start.elapsed(), ms(250));

    // 第一个是黑洞；第二个 250ms 开始，100ms 后被拒绝：第三个在 350ms 马上开始，不是 600ms
    let plan = [(v6(1), None), (v4(1), Some(Err(100))), (v6(2), Some(Ok(0)))];
    let start = tokio::time::Instant::now();
    let got = race(&[v6(1), v6(2), v4(1)], None, 443, |a| fake(&plan, a)).await;
    assert_eq!(got.unwrap().ip(), v6(2));
    assert_eq!(start.elapsed(), ms(350));

    // 都失败：返回最后一个错误
    let plan = [(v4(1), Some(Err(10))), (v4(2), Some(Err(20)))];
    let got = race(&[v4(1), v4(2)], None, 443, |a| fake(&plan, a)).await;
    assert_eq!(got.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
}

/// 手上的 IP 都连不上时，等晚到的解析结果，用它连上。
#[tokio::test]
async fn late_ips_join() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // 只监听了 IPv4，IPv6 的回环地址上这个端口连不上
    let refused: IpAddr = "::1".parse().unwrap();
    let late: Late = Box::pin(async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        vec![IpAddr::from([127, 0, 0, 1])]
    });
    let dialer = Dialer::default();
    let stream = dialer.tcp_any(&[refused], Some(late), port).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap().port(), port);

    // 没有晚到的：返回最后一个错误
    assert!(dialer.tcp_any(&[refused], None, port).await.is_err());
}
