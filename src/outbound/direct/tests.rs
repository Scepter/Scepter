use super::*;

/// 共用通道的接收端：没有包时 WouldBlock，空包也是包，发送方的地址原样给出。
#[tokio::test]
async fn packet_recv() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let local = socket.local_addr().unwrap();
    let mut recv = SharedRecv { socket };
    let mut buf = vec![0u8; dial::MAX_PACKET];
    assert_eq!(
        recv.try_recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let from = Address::Ip(peer.local_addr().unwrap());
    peer.send_to(b"", local).await.unwrap();
    peer.send_to(b"ping", local).await.unwrap();
    let mut got = Vec::new();
    while got.len() < 2 {
        recv.ready().await.unwrap();
        while let Ok(Some((range, from))) = recv.try_recv(&mut buf) {
            got.push((buf[range].to_vec(), from));
        }
    }
    assert_eq!(got, vec![(vec![], from.clone()), (b"ping".to_vec(), from)]);
}

/// 等通道收到下一个包。
async fn next(recv: &mut dyn PacketRecv) -> (Vec<u8>, Address) {
    let mut buf = vec![0u8; dial::MAX_PACKET];
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match recv.try_recv(&mut buf) {
                Ok(Some((range, from))) => return (buf[range].to_vec(), from),
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => recv.ready().await.unwrap(),
                Err(e) => panic!("{e}"),
            }
        }
    })
    .await
    .expect("等包超时")
}

/// 测试用的 direct 出站（DNS 服务器不会被问到：目标都是 IP）。
fn direct() -> Direct {
    let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
    let config = crate::config::Config::parse(text).unwrap();
    let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
    Direct::new(&DirectResolveConfig::default(), &dns, &Dialer::default()).unwrap()
}

fn budget() -> Arc<crate::budget::ByteBudget> {
    Arc::new(crate::budget::ByteBudget::new(1 << 20))
}

async fn bind(at: &str) -> UdpSocket {
    UdpSocket::bind(at).await.unwrap()
}

fn addr(socket: &UdpSocket) -> SocketAddr {
    socket.local_addr().unwrap()
}

/// 只发往一个地址的通道只收发往过的地址发来的包：陌生地址发来的收不到（不会被当成目标的回包）。
/// 独占的 flow 换到另一种协议的地址后两种都收，换回来也照样能发（Apple 上双栈 socket connect 过
/// 一种协议的地址后就收不到另一种协议的包，所以每种协议一个 socket）。
#[tokio::test]
async fn single_target_channel_filters_sources() {
    let (budget, direct) = (budget(), direct());
    let held = |data: &[u8]| Held::new(&budget, data).unwrap();
    let (target, stranger) = (bind("127.0.0.1:0").await, bind("127.0.0.1:0").await);

    let (mut send, mut recv) = direct.connect_packet(Some(addr(&target))).await.unwrap();
    send.send_to(held(b"hi"), &Address::Ip(addr(&target)))
        .unwrap();
    let mut buf = [0u8; 16];
    let (_, channel) = target.recv_from(&mut buf).await.unwrap();
    // 陌生地址先发，目标后发：只收到目标的
    stranger.send_to(b"spoof", channel).await.unwrap();
    target.send_to(b"reply", channel).await.unwrap();
    assert_eq!(
        next(recv.as_mut()).await,
        (b"reply".to_vec(), Address::Ip(addr(&target)))
    );

    // 本机没有 IPv6 时只测上面的
    let Ok(other) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let stranger6 = bind("[::1]:0").await;
    send.send_to(held(b"again"), &Address::Ip(addr(&other)))
        .unwrap();
    let (n, channel6) = other.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"again");
    stranger6.send_to(b"spoof", channel6).await.unwrap();
    other.send_to(b"back", channel6).await.unwrap();
    assert_eq!(
        next(recv.as_mut()).await,
        (b"back".to_vec(), Address::Ip(addr(&other)))
    );
    // 换之前发往的地址迟到的回包也收
    stranger.send_to(b"spoof", channel).await.unwrap();
    target.send_to(b"late", channel).await.unwrap();
    assert_eq!(
        next(recv.as_mut()).await,
        (b"late".to_vec(), Address::Ip(addr(&target)))
    );
    // 换回原来的地址
    send.send_to(held(b"home"), &Address::Ip(addr(&target)))
        .unwrap();
    let (n, _) = target.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"home");
}

/// socket 没 connect 时（还没发过包，或者 connect 不上），收包端照样只收发往过的地址发来的包。
#[tokio::test]
async fn unconnected_channel_still_filters() {
    let (target, stranger) = (bind("127.0.0.1:0").await, bind("127.0.0.1:0").await);
    let socket = Dialer::default().udp_to(addr(&target)).unwrap();
    let channel = SocketAddr::from(([127, 0, 0, 1], addr(&socket).port()));
    let (_send, mut recv) = pinned(socket, addr(&target), Dialer::default());
    stranger.send_to(b"spoof", channel).await.unwrap();
    target.send_to(b"reply", channel).await.unwrap();
    assert_eq!(
        next(&mut recv).await,
        (b"reply".to_vec(), Address::Ip(addr(&target)))
    );
}

/// 发包走 connect 过的 socket：每种协议的 socket connect 着它现在的目标，同一种协议换了地址就改连；
/// 换到另一种协议时原来那个 socket 不动。
#[tokio::test]
async fn single_target_channel_connects() {
    let budget = budget();
    let held = |data: &[u8]| Held::new(&budget, data).unwrap();
    let (a, b) = (bind("127.0.0.1:0").await, bind("127.0.0.1:0").await);
    let socket = Dialer::default().udp_to(addr(&a)).unwrap();
    let (mut send, _recv) = pinned(socket, addr(&a), Dialer::default());
    let peer = |send: &PinnedSend, family: usize| {
        send.pinned.sockets[family]
            .get()
            .map(|socket| socket.peer_addr().unwrap())
    };

    send.send_to(held(b"1"), &Address::Ip(addr(&a))).unwrap();
    assert_eq!(peer(&send, 0), Some(addr(&a)));
    send.send_to(held(b"2"), &Address::Ip(addr(&b))).unwrap();
    assert_eq!(peer(&send, 0), Some(addr(&b)));
    let mut buf = [0u8; 4];
    assert_eq!(a.recv(&mut buf).await.unwrap(), 1);
    assert_eq!(b.recv(&mut buf).await.unwrap(), 1);

    let Ok(c) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    send.send_to(held(b"3"), &Address::Ip(addr(&c))).unwrap();
    assert_eq!(peer(&send, 1), Some(addr(&c)));
    assert_eq!(peer(&send, 0), Some(addr(&b)), "IPv4 的 socket 不动");
    assert_eq!(c.recv(&mut buf).await.unwrap(), 1);
}

/// 之前的包引起的 ICMP 错误（这里是本机回的端口不可达）不影响只发往一个地址的通道。connect 过的 UDP socket
/// 把这个错误报在下一次收发上（只报一次）：收包端碰到时当成丢了一个包，不是通道坏了；发包时碰到，那次的包
/// 没发出去，要再发一次。
#[tokio::test]
async fn single_target_channel_ignores_icmp_errors() {
    let (budget, direct) = (budget(), direct());
    let held = |data: &[u8]| Held::new(&budget, data).unwrap();
    // 一个现在没人收的端口
    let to = addr(&bind("127.0.0.1:0").await);
    let (mut send, mut recv) = direct.connect_packet(Some(to)).await.unwrap();
    let mut buf = [0u8; 16];
    let wait = || tokio::time::sleep(std::time::Duration::from_millis(50));

    // 收包端先碰到
    send.send_to(held(b"one"), &Address::Ip(to)).unwrap();
    wait().await;
    match recv.try_recv(&mut buf) {
        Ok(None) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        other => panic!("{other:?}"),
    }
    // 发包时碰到
    send.send_to(held(b"two"), &Address::Ip(to)).unwrap();
    wait().await;
    let target = UdpSocket::bind(to).await.unwrap();
    send.send_to(held(b"three"), &Address::Ip(to)).unwrap();
    let (n, channel) = target.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"three");
    target.send_to(b"reply", channel).await.unwrap();
    assert_eq!(
        next(recv.as_mut()).await,
        (b"reply".to_vec(), Address::Ip(to))
    );
}

/// 链路本地的目标带着作用域（从哪块网卡发），发包时丢掉它系统就不知道往哪发。回包的发送方也带作用域，
/// 比较来源时不看它。
#[tokio::test]
async fn link_local_target_keeps_scope() {
    // 环回网卡上有链路本地地址时才测（macOS 默认有 fe80::1%lo0）
    let found = getifaddrs::getifaddrs()
        .unwrap()
        .find_map(|i| match i.address {
            getifaddrs::Address::V6(a)
                if i.flags.contains(getifaddrs::InterfaceFlags::LOOPBACK)
                    && a.address.is_unicast_link_local() =>
            {
                Some((a.address, i.index?))
            }
            _ => None,
        });
    let Some((ip, index)) = found else {
        return;
    };
    let target = UdpSocket::bind(SocketAddr::V6(std::net::SocketAddrV6::new(ip, 0, 0, index)))
        .await
        .unwrap();
    let to = addr(&target);
    let (budget, direct) = (budget(), direct());
    let (mut send, mut recv) = direct.connect_packet(Some(to)).await.unwrap();
    send.send_to(Held::new(&budget, b"hi").unwrap(), &Address::Ip(to))
        .unwrap();
    let mut buf = [0u8; 4];
    let (_, channel) = target.recv_from(&mut buf).await.unwrap();
    target.send_to(b"back", channel).await.unwrap();
    assert_eq!(
        next(recv.as_mut()).await,
        (b"back".to_vec(), Address::Ip(canonical(to)))
    );
}

/// 收包端在等的时候，发送端为另一种协议新建了 socket：要叫醒它去收新 socket 上的包。
/// 收包端这里不带计时器，没人叫醒就一直等下去。
#[tokio::test]
async fn receiver_picks_up_new_socket() {
    let budget = budget();
    let held = |data: &[u8]| Held::new(&budget, data).unwrap();
    let a = bind("127.0.0.1:0").await;
    let Ok(c) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let socket = Dialer::default().udp_to(addr(&a)).unwrap();
    let (mut send, mut recv) = pinned(socket, addr(&a), Dialer::default());
    let waiting = tokio::spawn(async move {
        let mut buf = [0u8; 16];
        loop {
            match recv.try_recv(&mut buf) {
                Ok(Some((range, from))) => return (buf[range].to_vec(), from),
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => recv.ready().await.unwrap(),
                Err(e) => panic!("{e}"),
            }
        }
    });
    // 让收包端先等在 IPv4 的 socket 上
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    send.send_to(held(b"v6"), &Address::Ip(addr(&c))).unwrap();
    let mut buf = [0u8; 4];
    let (_, channel6) = c.recv_from(&mut buf).await.unwrap();
    c.send_to(b"back", channel6).await.unwrap();
    let got = tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
        .await
        .expect("收包端没被叫醒")
        .unwrap();
    assert_eq!(got, (b"back".to_vec(), Address::Ip(addr(&c))));
}
