//! TUN 入站：从网卡收原始 IP 包，变成 TCP 连接和 UDP 包交给 Tunnel / UdpSession。
//! 原始包不进入 Tunnel（docs/architecture.md 第 1 节）。
//!
//! - TCP 交给系统自己的协议栈（和 sing-box 的 system 栈一样）：在网卡地址上开一个 TCP 监听，
//!   客户端的包改写成"网卡的下一个地址:转换端口 → 监听"写回网卡，系统回的包再改回去（见 [`nat`]）。
//!   握手、重传、窗口都由系统处理。监听接受连接后按转换端口找回原来的目标，再去连目标，
//!   所以目标连不上时，客户端看到的是"连上后马上断开"。
//! - UDP 不需要协议栈：直接解析，整个网卡共用一个 UdpSession，同一来源发往不同目标的包进同一个映射（EIM）；
//!   回包以实际的发送方为源地址构造好写回网卡，没联系过的地址也照样写（EIF）。
//! - 发往 `system-dns` 地址的查询，由 config::build 加在最前面的隐含规则劫持。
//! - ICMP、分片、IPv6 扩展头不处理（ping 不通，超过 MTU 的 UDP 包收不到）。
//!
//! 网卡上接管哪些 IP 由系统路由表决定，内核现在不改路由表（docs/dns-design/tun.md 第 4 节）。

mod nat;
mod packet;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use ipnet::IpNet;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use self::nat::{Flow, Nat};
use self::packet::Proto;
use crate::platform::{self, TunDevice};
use crate::session::{Address, Metadata, Network};
use crate::tunnel::Tunnel;

/// 网卡的 MTU。
const MTU: u16 = 1500;
/// 网卡刚建好时地址可能还没生效（比如还在做重复地址检测），监听会报"地址不可用"，最多再试几次。
const LISTEN_RETRIES: u32 = 3;
const LISTEN_RETRY_DELAY: Duration = Duration::from_secs(1);

/// 检查网卡地址：至少一个，IPv4、IPv6 各最多一个，网段里要有网卡地址的下一个地址。
pub fn check_address(address: &[IpNet]) -> anyhow::Result<()> {
    if address.is_empty() {
        bail!("address 不能为空");
    }
    for (i, net) in address.iter().enumerate() {
        if address[..i]
            .iter()
            .any(|n| n.addr().is_ipv4() == net.addr().is_ipv4())
        {
            bail!("address 里 IPv4、IPv6 各最多写一个");
        }
        if next_address(net).is_none() {
            bail!(
                "网段 {net} 里要有网卡地址的下一个地址（TCP 转发要用它，system-dns 也在这个地址上）"
            );
        }
    }
    Ok(())
}

/// 网段里网卡地址的下一个：转发 TCP 时当作源地址，开了 `system-dns` 时也是 DNS 地址。网段放不下时返回 None。
pub fn next_address(net: &IpNet) -> Option<IpAddr> {
    let next = match net {
        IpNet::V4(n) => IpAddr::V4(Ipv4Addr::from_bits(n.addr().to_bits().checked_add(1)?)),
        IpNet::V6(n) => IpAddr::V6(Ipv6Addr::from_bits(n.addr().to_bits().checked_add(1)?)),
    };
    // IPv4 网段最后一个是广播地址（/31、/32 没有）
    let broadcast = matches!(net, IpNet::V4(n) if n.prefix_len() < 31 && next == n.broadcast());
    (net.contains(&next) && !broadcast).then_some(next)
}

/// 网卡上的一个地址，和在这个地址上接收转发来的 TCP 连接的监听。
pub struct Iface {
    net: IpNet,
    listener: TcpListener,
}

/// 打开网卡并在网卡地址上监听。和 `serve` 分开，是为了让"没有权限"这类错误在启动时就返回。
/// `address` 已由 config::build 检查过。
pub async fn open(
    tag: &str,
    address: &[IpNet],
) -> anyhow::Result<(tun_rs::AsyncDevice, Vec<Iface>)> {
    let device = platform::open_tun(address, MTU).with_context(|| {
        format!("入站 {tag} 打开 TUN 网卡失败（需要管理员权限，Windows 还要 wintun.dll）")
    })?;
    let mut ifaces = Vec::new();
    for &net in address {
        let listener = listen(net.addr())
            .await
            .with_context(|| format!("入站 {tag} 在网卡地址 {} 上监听 TCP 失败", net.addr()))?;
        ifaces.push(Iface { net, listener });
    }
    let name = device.name().unwrap_or_default();
    tracing::info!("入站 {tag} 打开 TUN 网卡 {name}，地址 {address:?}");
    Ok((device, ifaces))
}

async fn listen(ip: IpAddr) -> io::Result<TcpListener> {
    let mut retries = LISTEN_RETRIES;
    loop {
        match TcpListener::bind((ip, 0)).await {
            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable && retries > 0 => {
                retries -= 1;
                tokio::time::sleep(LISTEN_RETRY_DELAY).await;
            }
            result => return result,
        }
    }
}

pub async fn serve<D: TunDevice>(
    tag: String,
    device: D,
    ifaces: Vec<Iface>,
    system_dns: bool,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    let nat = Arc::new(Nat::new());
    let mut sides = Vec::new();
    // 这几件事都一直运行，任何一个结束都说明出错了，整个入站随之结束。
    // 任务归 JoinSet 所有，入站被取消时一起中止
    let mut tasks = JoinSet::new();
    for Iface { net, listener } in ifaces {
        let side = Side {
            net,
            peer: next_address(&net).expect("config::build 检查过"),
            port: listener.local_addr()?.port(),
        };
        sides.push(side);
        let (tag, nat, tunnel) = (tag.clone(), nat.clone(), tunnel.clone());
        tasks.spawn(async move {
            let (name, limits) = (tag.clone(), tunnel.clone());
            super::serve_tcp(&name, listener, &limits, move |stream, peer| {
                handle_tcp(
                    stream,
                    peer,
                    side.peer,
                    nat.clone(),
                    tag.clone(),
                    tunnel.clone(),
                )
            })
            .await
        });
    }
    let stack = Stack {
        sides,
        system_dns,
        nat,
    };
    tasks.spawn(forward(tag, device, stack, tunnel));
    tasks.join_next().await.expect("有任务")??;
    bail!("TUN 入站意外结束")
}

/// 网卡在一种 IP 上的设置。
#[derive(Clone, Copy)]
struct Side {
    /// 网卡地址和网段，TCP 监听在网卡地址上。
    net: IpNet,
    /// 网卡地址的下一个，改写后 TCP 包的源地址。
    peer: IpAddr,
    /// TCP 监听的端口。
    port: u16,
}

/// 决定网卡收到的包怎么处理。
struct Stack {
    sides: Vec<Side>,
    system_dns: bool,
    nat: Arc<Nat>,
}

impl Stack {
    /// 原地改写 TCP 包，返回 true 表示要写回网卡，false 表示丢掉。
    fn tcp(&self, buf: &mut [u8], p: &packet::Packet) -> bool {
        let Some(side) = self
            .sides
            .iter()
            .find(|s| s.net.addr().is_ipv4() == p.dst.is_ipv4())
        else {
            return false;
        };
        let listener = SocketAddr::new(side.net.addr(), side.port);
        // 系统协议栈回给客户端的包：改回原来的目标 → 客户端
        if p.src == listener && p.dst.ip() == side.peer {
            let Some(flow) = self.nat.back(p.dst.port()) else {
                return false;
            };
            p.rewrite_tcp(buf, flow.dst, flow.client);
            return true;
        }
        if !self.allowed(p.dst) {
            return false;
        }
        let flow = Flow {
            client: p.src,
            dst: p.dst,
        };
        let Some(port) = self.nat.forward(flow, p.is_syn(buf)) else {
            return false;
        };
        p.rewrite_tcp(buf, SocketAddr::new(side.peer, port), listener);
        true
    }

    /// 发往 `dst` 的包能不能转发。
    ///
    /// 广播、组播、环回、链路本地地址不转发。网卡自己的网段里也没有别的主机：发往那里的包要么是给
    /// `system-dns` 的查询，要么是广播（比如 Windows 往 172.19.0.3 发的 NetBIOS 广播）或者误发的包，
    /// 后者转出去只会被路由回网卡，形成环路。
    fn allowed(&self, dst: SocketAddr) -> bool {
        let ip = dst.ip();
        let special = match ip {
            IpAddr::V4(a) => {
                a.is_broadcast()
                    || a.is_multicast()
                    || a.is_unspecified()
                    || a.is_loopback()
                    || a.is_link_local()
            }
            IpAddr::V6(a) => {
                a.is_multicast()
                    || a.is_unspecified()
                    || a.is_loopback()
                    || a.is_unicast_link_local()
            }
        };
        !special
            && self.sides.iter().all(|s| {
                !s.net.contains(&ip) || (self.system_dns && ip == s.peer && dst.port() == 53)
            })
    }
}

/// 收发网卡上的包：TCP 包改写后写回，UDP 包交给 UdpSession，UdpSession 的回包构造好写回。
async fn forward<D: TunDevice>(
    tag: String,
    device: D,
    stack: Stack,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    let mut session = tunnel.udp_session(tag);
    let mut buf = vec![0u8; u16::MAX.into()];
    loop {
        tokio::select! {
            received = device.recv(&mut buf) => {
                let n = received.context("从 TUN 网卡收包失败")?;
                let Some(p) = packet::parse(&buf[..n]) else {
                    tracing::trace!("丢掉一个不支持的包（{n} 字节）");
                    continue;
                };
                match p.proto {
                    Proto::Tcp => {
                        if stack.tcp(&mut buf[..p.len], &p) {
                            write(&device, &buf[..p.len]).await;
                        }
                    }
                    Proto::Udp => {
                        if stack.allowed(p.dst) {
                            let dst = Address::from_ip(p.dst.ip(), p.dst.port());
                            session.submit(p.src, dst, p.payload(&buf).to_vec());
                        }
                    }
                }
            }
            reply = session.recv() => {
                // 写回网卡的包要有源 IP。上游 socks5 回包的地址是域名，或者和客户端不是同一种 IP 时，
                // 构造不出这个包，只能丢
                let packet = match &reply.from {
                    Address::Ip(from) => packet::udp(*from, reply.client, reply.data()),
                    Address::Domain(..) => None,
                };
                match packet {
                    Some(packet) => write(&device, &packet).await,
                    None => tracing::debug!("回包的发送方 {} 没法写回 {}，丢掉", reply.from, reply.client),
                }
            }
        }
    }
}

/// 写失败只丢这一个包，和发 UDP 包失败一样。
async fn write<D: TunDevice>(device: &D, packet: &[u8]) {
    if let Err(e) = device.send(packet).await {
        tracing::debug!("写 TUN 网卡失败: {e}");
    }
}

/// 监听接受的连接都是改写过的：来自网卡地址的下一个地址 `peer_ip`，端口是转换端口。
async fn handle_tcp(
    mut stream: TcpStream,
    peer: SocketAddr,
    peer_ip: IpAddr,
    nat: Arc<Nat>,
    tag: String,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    if peer.ip() != peer_ip {
        bail!("不是从网卡转发来的连接");
    }
    // `_open` 活到连接结束，这期间转换端口不会换给别的连接
    let Some((flow, _open)) = nat.open(peer.port()) else {
        bail!("找不到转换端口 {} 对应的连接", peer.port());
    };
    let dst = Address::from_ip(flow.dst.ip(), flow.dst.port());
    let mut meta = Metadata::new(tag, Network::Tcp, flow.client, dst);
    let remote = tunnel.connect(&mut meta).await?;
    tunnel.serve(&meta, remote, &mut stream).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;
    use tokio::sync::{Mutex, mpsc};

    use super::*;
    use crate::config::{self, Config};

    const TIMEOUT: Duration = Duration::from_secs(5);
    /// 客户端用网卡自己的地址发包，和系统的做法一样。
    const CLIENT: [u8; 4] = [172, 19, 0, 1];
    const PEER: [u8; 4] = [172, 19, 0, 2];
    /// 外面的一个地址（TEST-NET-1）。
    const REMOTE: [u8; 4] = [192, 0, 2, 1];

    /// 用两个队列代替网卡：测试往 `inject` 里放包，从 `sent` 里取内核写出的包。
    struct FakeDevice {
        inject: Mutex<mpsc::Receiver<Vec<u8>>>,
        sent: mpsc::UnboundedSender<Vec<u8>>,
    }

    impl TunDevice for FakeDevice {
        async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            let packet = self.inject.lock().await.recv().await;
            let packet = packet.ok_or(io::ErrorKind::BrokenPipe)?;
            buf[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        }

        async fn send(&self, packet: &[u8]) -> io::Result<usize> {
            let _ = self.sent.send(packet.to_vec());
            Ok(packet.len())
        }
    }

    /// 网卡另一头的"系统"。
    struct Host {
        inject: mpsc::Sender<Vec<u8>>,
        sent: mpsc::UnboundedReceiver<Vec<u8>>,
        /// TCP 监听的端口。测试里监听在 127.0.0.1 上，只用来占一个端口，不会真的收到连接
        port: u16,
    }

    impl Host {
        /// 起一个 TUN 入站（direct 出站、system-dns），`dns` 是上游 DNS 服务器。
        /// 发往 [`REMOTE`] 的连接改成连本机的 `echo`：TUN 不转发发往环回地址的包。
        async fn start(dns: SocketAddr, echo: SocketAddr) -> Self {
            let text = format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, system-dns: true }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ ip-cidr: 192.0.2.1/32 }}, override: '{echo}' }}]
  final: direct"
            );
            let tunnel = Arc::new(config::build::build(&Config::parse(&text).unwrap()).unwrap());
            let (inject, inject_rx) = mpsc::channel(64);
            let (sent_tx, sent) = mpsc::unbounded_channel();
            let device = FakeDevice {
                inject: Mutex::new(inject_rx),
                sent: sent_tx,
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let iface = Iface {
                net: "172.19.0.1/30".parse().unwrap(),
                listener,
            };
            tokio::spawn(serve("tun-in".into(), device, vec![iface], true, tunnel));
            Host { inject, sent, port }
        }

        async fn send(&self, packet: Vec<u8>) {
            self.inject.send(packet).await.unwrap();
        }

        /// 等下一个写回网卡的包，返回（解析结果, 原始包）。
        async fn next(&mut self) -> (packet::Packet, Vec<u8>) {
            let packet = tokio::time::timeout(TIMEOUT, self.sent.recv())
                .await
                .expect("等不到包")
                .unwrap();
            assert!(packet::checksums_ok(&packet));
            (packet::parse(&packet).unwrap(), packet)
        }
    }

    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    fn udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
        packet::udp(src, dst, payload).unwrap()
    }

    fn syn(src: SocketAddr, dst: SocketAddr, ack: bool) -> Vec<u8> {
        let (SocketAddr::V4(s), SocketAddr::V4(d)) = (src, dst) else {
            unreachable!()
        };
        let mut builder = PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64)
            .tcp(s.port(), d.port(), 1000, 65535)
            .syn();
        if ack {
            builder = builder.ack(1);
        }
        let mut packet = Vec::new();
        builder.write(&mut packet, &[]).unwrap();
        packet
    }

    /// 本机起一个 UDP 服务器，`respond` 决定怎么回。
    async fn udp_server(respond: fn(&[u8]) -> Vec<u8>) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                socket.send_to(&respond(&buf[..n]), from).await.unwrap();
            }
        });
        addr
    }

    /// 假 DNS：一律回答一条 A 记录 127.0.0.1。
    fn fake_dns(query: &[u8]) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2] |= 0x80;
        response[7] = 1;
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
        response
    }

    #[test]
    fn address() {
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        assert!(check_address(&[net("172.19.0.1/30"), net("fdfe::1/126")]).is_ok());
        assert!(check_address(&[net("172.19.0.1/30"), net("10.0.0.1/24")]).is_err());
        assert!(check_address(&[net("172.19.0.1/32")]).is_err());
        assert!(check_address(&[]).is_err());
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert_eq!(next_address(&net("172.19.0.1/30")), ip("172.19.0.2"));
        assert_eq!(next_address(&net("fdfe::1/126")), ip("fdfe::2"));
        assert_eq!(next_address(&net("172.19.0.0/31")), ip("172.19.0.1"));
        // 下一个是广播地址，或者已经出了网段
        assert_eq!(next_address(&net("172.19.0.2/30")), None);
        assert_eq!(next_address(&net("172.19.0.1/32")), None);
    }

    #[test]
    fn allowed() {
        let side = |net: &str, peer: &str| Side {
            net: net.parse().unwrap(),
            peer: peer.parse().unwrap(),
            port: 1,
        };
        let stack = |system_dns| Stack {
            sides: vec![
                side("172.19.0.1/30", "172.19.0.2"),
                side("fdfe::1/126", "fdfe::2"),
            ],
            system_dns,
            nat: Arc::new(Nat::new()),
        };
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let on = stack(true);
        assert!(on.allowed(addr("1.1.1.1:443")));
        assert!(on.allowed(addr("172.19.0.2:53")));
        assert!(on.allowed(addr("[fdfe::2]:53")));
        // system-dns 地址只放行 53 端口，否则 direct 出去又被路由回网卡
        assert!(!on.allowed(addr("172.19.0.2:80")));
        // 广播地址、网卡自己的地址、组播
        assert!(!on.allowed(addr("172.19.0.3:137")));
        assert!(!on.allowed(addr("172.19.0.1:53")));
        assert!(!on.allowed(addr("224.0.0.251:5353")));
        assert!(!on.allowed(addr("[ff02::fb]:5353")));
        // 没开 system-dns 时，下一个地址也是网段里的普通地址
        assert!(!stack(false).allowed(addr("172.19.0.2:53")));
    }

    #[tokio::test]
    async fn udp_dns_and_forward() {
        let dns = udp_server(fake_dns).await;
        let echo = udp_server(|data| data.to_vec()).await;
        let mut host = Host::start(dns, echo).await;
        let client = v4(CLIENT, 5000);

        // 发给 system-dns 地址的查询由 DNS 模块回答，回包的源地址是查询的目标
        let system_dns = v4(PEER, 53);
        // id 7，查 example.com 的 A 记录
        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
        query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
        host.send(udp(client, system_dns, &query)).await;
        let (p, packet) = host.next().await;
        assert_eq!((p.src, p.dst), (system_dns, client));
        let answer = p.payload(&packet);
        assert_eq!(&answer[..2], &[0, 7]);
        assert!(answer.ends_with(&[127, 0, 0, 1]));

        // 普通 UDP 按路由直连，回包以实际发送方的地址写回；空包也能来回
        for data in [&b"ping"[..], b""] {
            host.send(udp(client, v4(REMOTE, 7), data)).await;
            let (p, packet) = host.next().await;
            assert_eq!((p.src, p.dst, p.payload(&packet)), (echo, client, data));
        }
    }

    #[tokio::test]
    async fn bad_packets_are_dropped_alone() {
        let echo = udp_server(|data| data.to_vec()).await;
        let mut host = Host::start(v4([127, 0, 0, 1], 53), echo).await;
        let client = v4(CLIENT, 5000);
        let remote = v4(REMOTE, 7);

        let mut fragment = udp(client, remote, &[0; 100]);
        fragment[6] |= 0x20;
        host.send(fragment).await;
        let mut zero_len = udp(client, remote, b"x");
        zero_len[24..26].fill(0);
        host.send(zero_len).await;
        host.send(vec![0x45, 0, 0]).await;
        // 发往 system-dns 地址其他端口的 TCP、网段里的广播：丢掉
        host.send(syn(client, v4(PEER, 80), false)).await;
        host.send(udp(client, v4([172, 19, 0, 3], 137), b"x")).await;
        // 不是 SYN、没有转换的 TCP 包
        host.send(syn(client, v4([1, 2, 3, 4], 80), true)).await;
        // 环回地址
        host.send(udp(client, echo, b"x")).await;

        // 上面的包都没有写回网卡，入站也还在
        host.send(udp(client, remote, b"ping")).await;
        let (p, packet) = host.next().await;
        assert_eq!((p.src, p.payload(&packet)), (echo, &b"ping"[..]));
    }

    #[tokio::test]
    async fn tcp_rewrite() {
        let unused = v4([127, 0, 0, 1], 9);
        let mut host = Host::start(unused, unused).await;
        let client = v4(CLIENT, 5001);
        let target = v4([1, 2, 3, 4], 443);
        let listener = v4(CLIENT, host.port);

        // 客户端的 SYN 改写成从网卡的下一个地址发往监听
        host.send(syn(client, target, false)).await;
        let (p, _) = host.next().await;
        assert_eq!((p.dst, p.src.ip()), (listener, IpAddr::from(PEER)));
        let nat = p.src;

        // 重传的 SYN 用同一个转换端口
        host.send(syn(client, target, false)).await;
        assert_eq!(host.next().await.0.src, nat);

        // 系统的回包改回"目标 → 客户端"
        host.send(syn(listener, nat, true)).await;
        let (p, _) = host.next().await;
        assert_eq!((p.src, p.dst), (target, client));
    }
}
