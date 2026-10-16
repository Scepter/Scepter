//! TUN 入站：从网卡收原始 IP 包，交给用户态协议栈（netstack-smoltcp，基于 smoltcp）变成 TCP 流和 UDP 包，
//! 再交给 Tunnel / UdpSession。原始包不进入 Tunnel（docs/architecture.md 第 1 节）。
//!
//! - TCP：协议栈先和客户端完成握手，再去连目标（sing-box、mihomo 也是这样）。
//!   所以目标连不上时，客户端看到的是"连上后马上断开"，而不是"连接被拒绝"。
//! - UDP：整个网卡共用一个 UdpSession，同一来源发往不同目标的包进同一个映射（EIM）；
//!   回包以实际的发送方为源地址写回网卡，没联系过的地址也照样写（EIF）。
//! - 发往 `system-dns` 地址的查询，由 config::build 加在最前面的隐含规则劫持。
//! - ICMP 不处理（ping 不通）。
//!
//! 网卡上接管哪些 IP 由系统路由表决定，内核现在不改路由表（docs/dns-design/tun.md 第 4 节）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, bail};
use futures::{FutureExt, SinkExt, StreamExt};
use ipnet::IpNet;
use netstack_smoltcp::{Stack, StackBuilder, TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;

use crate::platform::{self, TunDevice};
use crate::session::{Address, Metadata, Network};
use crate::tunnel::Tunnel;

/// 网卡和协议栈的 MTU，两边必须一致。
const MTU: u16 = 1500;

/// 检查网卡地址：至少一个，IPv4、IPv6 各最多一个。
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
    }
    Ok(())
}

/// `system-dns` 用的地址：网段里网卡地址的下一个。网段放不下时返回 None。
pub fn dns_address(net: &IpNet) -> Option<IpAddr> {
    let next = match net {
        IpNet::V4(n) => IpAddr::V4(Ipv4Addr::from_bits(n.addr().to_bits().checked_add(1)?)),
        IpNet::V6(n) => IpAddr::V6(Ipv6Addr::from_bits(n.addr().to_bits().checked_add(1)?)),
    };
    // IPv4 网段最后一个是广播地址（/31、/32 没有）
    let broadcast = matches!(net, IpNet::V4(n) if n.prefix_len() < 31 && next == n.broadcast());
    (net.contains(&next) && !broadcast).then_some(next)
}

/// 打开网卡。和 `serve` 分开，是为了让"没有权限"这类错误在启动时就返回。
pub fn open(tag: &str, address: &[IpNet]) -> anyhow::Result<tun_rs::AsyncDevice> {
    let device = platform::open_tun(address, MTU)
        .with_context(|| format!("入站 {tag} 打开 TUN 网卡失败（需要管理员权限）"))?;
    let name = device.name().unwrap_or_default();
    tracing::info!("入站 {tag} 打开 TUN 网卡 {name}，地址 {address:?}");
    Ok(device)
}

/// 网卡自己的网段里没有别的主机：发往那里的包要么是给 `system-dns` 的查询，要么是广播
/// （比如 Windows 往 172.19.0.3 发的 NetBIOS 广播）。后者转出去只会被路由回网卡，形成环路，所以在协议栈前面丢掉。
fn outside_own_subnet(address: &[IpNet], system_dns: bool) -> impl Fn(&IpAddr) -> bool + 'static {
    let address = address.to_vec();
    move |dst| {
        address
            .iter()
            .all(|net| !net.contains(dst) || (system_dns && dns_address(net) == Some(*dst)))
    }
}

pub async fn serve<D: TunDevice>(
    tag: String,
    device: D,
    address: &[IpNet],
    system_dns: bool,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    let allowed = outside_own_subnet(address, system_dns);
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(MTU.into())
        .add_ip_filter_fn(move |_, dst| allowed(dst))
        .build()?;
    let (runner, udp, tcp) = (
        runner.expect("开了 TCP 就有"),
        udp.expect("开了 UDP"),
        tcp.expect("开了 TCP"),
    );
    let device = Arc::new(device);
    let (to_stack, from_stack) = stack.split();

    // 这几件事都一直运行，任何一个结束都说明出错了，整个入站随之结束。
    // 任务归 JoinSet 所有，入站被取消时一起中止
    let mut tasks = JoinSet::new();
    tasks.spawn(async move { runner.await.context("协议栈出错") });
    tasks.spawn(read_device(device.clone(), to_stack));
    tasks.spawn(write_device(device, from_stack));
    tasks.spawn(serve_tcp(tag.clone(), tcp, tunnel.clone()));
    tasks.spawn(serve_udp(tag, udp, tunnel));
    tasks.join_next().await.expect("有任务")??;
    bail!("TUN 入站意外结束")
}

/// 网卡 → 协议栈。
async fn read_device<D: TunDevice>(
    device: Arc<D>,
    mut stack: futures::stream::SplitSink<Stack, Vec<u8>>,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; u16::MAX.into()];
    loop {
        let n = device.recv(&mut buf).await.context("从 TUN 网卡收包失败")?;
        let packet = &buf[..n];
        // 先检查一遍 IP 头和 TCP/UDP 头：协议栈的 UDP 接收端遇到坏包会直接结束，不能让它看到
        if etherparse::SlicedPacket::from_ip(packet).is_err() {
            tracing::trace!("丢掉一个格式不对的包（{n} 字节）");
            continue;
        }
        // 协议栈的队列满了就等：TCP 靠这个减速
        match stack.send(packet.to_vec()).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                tracing::trace!("协议栈不收这个包: {e}");
            }
            Err(e) => return Err(e).context("协议栈已关闭"),
        }
    }
}

/// 协议栈 → 网卡。
async fn write_device<D: TunDevice>(
    device: Arc<D>,
    mut stack: futures::stream::SplitStream<Stack>,
) -> anyhow::Result<()> {
    while let Some(packet) = stack.next().await {
        let packet = packet.context("协议栈出错")?;
        // 写失败只丢这一个包，和发 UDP 包失败一样
        if let Err(e) = device.send(&packet).await {
            tracing::debug!("写 TUN 网卡失败: {e}");
        }
    }
    bail!("协议栈已关闭")
}

async fn serve_tcp(
    tag: String,
    mut listener: TcpListener,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    // 同 inbound::serve_tcp：连接任务归入站所有，入站结束时一起中止
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.next() => {
                let Some((stream, source, dst)) = accepted else {
                    bail!("协议栈已关闭");
                };
                let conn = handle_tcp(stream, source, dst, tag.clone(), tunnel.clone());
                conns.spawn(async move {
                    if let Err(e) = conn.await {
                        tracing::debug!("{source} 连接结束: {e:#}");
                    }
                });
            }
            Some(_) = conns.join_next() => {}
        }
    }
}

async fn handle_tcp(
    mut stream: TcpStream,
    source: SocketAddr,
    dst: SocketAddr,
    tag: String,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    let dst = Address::from_ip(dst.ip(), dst.port());
    let mut meta = Metadata::new(tag, Network::Tcp, source, dst);
    let peer = tunnel.connect(&mut meta).await?;
    tunnel.serve(&meta, peer, &mut stream).await?;
    Ok(())
}

async fn serve_udp(tag: String, socket: UdpSocket, tunnel: Arc<Tunnel>) -> anyhow::Result<()> {
    let (mut from_stack, mut to_stack) = socket.split();
    let mut session = tunnel.udp_session(tag);
    loop {
        tokio::select! {
            received = from_stack.next() => {
                let Some((data, source, dst)) = received else {
                    bail!("协议栈已关闭");
                };
                session.submit(source, Address::from_ip(dst.ip(), dst.port()), data);
            }
            reply = session.recv() => {
                // 写回网卡的包要有源 IP。上游 socks5 回包的地址是域名，或者和客户端不是同一种 IP 时，
                // 构造不出这个包，只能丢
                let from = match &reply.from {
                    Address::Ip(from) if from.is_ipv4() == reply.client.is_ipv4() => *from,
                    from => {
                        tracing::debug!("回包的发送方 {from} 没法写回 {}，丢掉", reply.client);
                        continue;
                    }
                };
                // 不等待：协议栈的队列满了就丢，同 UdpSession 的约定
                match to_stack.send((reply.data().to_vec(), from, reply.client)).now_or_never() {
                    Some(Ok(())) => {}
                    Some(Err(e)) => tracing::debug!("回包写入协议栈失败: {e}"),
                    None => tracing::trace!("协议栈队列已满，丢掉发给 {} 的回包", reply.client),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use etherparse::{InternetSlice, PacketBuilder, SlicedPacket, TransportSlice};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Mutex, mpsc};

    use super::*;
    use crate::config::{self, Config};

    const TIMEOUT: Duration = Duration::from_secs(5);
    /// 客户端用网卡自己的地址发包，和系统的做法一样。
    const CLIENT: [u8; 4] = [172, 19, 0, 1];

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
    }

    impl Host {
        /// 起一个 TUN 入站（direct 出站、system-dns），`dns` 是上游 DNS 服务器。
        fn start(dns: SocketAddr) -> Self {
            let text = format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, system-dns: true }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
            );
            let tunnel = Arc::new(config::build::build(&Config::parse(&text).unwrap()).unwrap());
            let (inject, inject_rx) = mpsc::channel(64);
            let (sent_tx, sent) = mpsc::unbounded_channel();
            let device = FakeDevice {
                inject: Mutex::new(inject_rx),
                sent: sent_tx,
            };
            let address = ["172.19.0.1/30".parse().unwrap()];
            tokio::spawn(
                async move { serve("tun-in".into(), device, &address, true, tunnel).await },
            );
            Host { inject, sent }
        }

        async fn send(&self, packet: Vec<u8>) {
            self.inject.send(packet).await.unwrap();
        }

        /// 等一个满足条件的包，其他的跳过（比如协议栈发的纯 ACK）。
        async fn expect<T>(&mut self, mut pick: impl FnMut(&SlicedPacket) -> Option<T>) -> T {
            let wait = async {
                loop {
                    let packet = self.sent.recv().await.unwrap();
                    if let Some(found) = pick(&SlicedPacket::from_ip(&packet).unwrap()) {
                        return found;
                    }
                }
            };
            tokio::time::timeout(TIMEOUT, wait).await.expect("等不到包")
        }
    }

    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    fn udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let (SocketAddr::V4(s), SocketAddr::V4(d)) = (src, dst) else {
            unreachable!()
        };
        let builder =
            PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64).udp(s.port(), d.port());
        let mut packet = Vec::new();
        builder.write(&mut packet, payload).unwrap();
        packet
    }

    /// 取出 UDP 包的（源地址, 目标地址, 内容）。
    fn parse_udp(p: &SlicedPacket) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
        let (Some(InternetSlice::Ipv4(net)), Some(TransportSlice::Udp(u))) = (&p.net, &p.transport)
        else {
            return None;
        };
        let net = net.header();
        Some((
            v4(net.source(), u.source_port()),
            v4(net.destination(), u.destination_port()),
            u.payload().to_vec(),
        ))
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
        assert!(check_address(&[]).is_err());
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert_eq!(dns_address(&net("172.19.0.1/30")), ip("172.19.0.2"));
        assert_eq!(dns_address(&net("fdfe::1/126")), ip("fdfe::2"));
        assert_eq!(dns_address(&net("172.19.0.0/31")), ip("172.19.0.1"));
        // 下一个是广播地址，或者已经出了网段
        assert_eq!(dns_address(&net("172.19.0.2/30")), None);
        assert_eq!(dns_address(&net("172.19.0.1/32")), None);
    }

    #[test]
    fn own_subnet() {
        let address = ["172.19.0.1/30".parse().unwrap()];
        let allowed = outside_own_subnet(&address, true);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(allowed(&ip("1.1.1.1")));
        assert!(allowed(&ip("172.19.0.2")));
        // 广播地址、网卡自己的地址
        assert!(!allowed(&ip("172.19.0.3")));
        assert!(!allowed(&ip("172.19.0.1")));
        // 没开 system-dns 时，下一个地址也是网段里的普通地址
        assert!(!outside_own_subnet(&address, false)(&ip("172.19.0.2")));
    }

    #[tokio::test]
    async fn udp_dns_and_forward() {
        let dns = udp_server(fake_dns).await;
        let echo = udp_server(|data| data.to_vec()).await;
        let mut host = Host::start(dns);
        let client = v4(CLIENT, 5000);

        // 发给 system-dns 地址的查询由 DNS 模块回答，回包的源地址是查询的目标
        let system_dns = v4([172, 19, 0, 2], 53);
        // id 7，查 example.com 的 A 记录
        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
        query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
        host.send(udp(client, system_dns, &query)).await;
        let (from, to, answer) = host.expect(parse_udp).await;
        assert_eq!((from, to), (system_dns, client));
        assert_eq!(&answer[..2], &[0, 7]);
        assert!(answer.ends_with(&[127, 0, 0, 1]));

        // 普通 UDP 按路由直连，回包以对方的地址写回
        host.send(udp(client, echo, b"ping")).await;
        let (from, to, data) = host.expect(parse_udp).await;
        assert_eq!((from, to, data.as_slice()), (echo, client, &b"ping"[..]));
    }

    #[tokio::test]
    async fn tcp_forward() {
        // 本机的 TCP 回声服务器
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
        });
        let mut host = Host::start(v4([127, 0, 0, 1], 53));
        let segment = |seq: u32| {
            PacketBuilder::ipv4(CLIENT, [127, 0, 0, 1], 64).tcp(5001, server.port(), seq, 65535)
        };
        // 取出 TCP 段的（SYN 且 ACK, 序号, 内容）
        let tcp = |p: &SlicedPacket| match &p.transport {
            Some(TransportSlice::Tcp(t)) => Some((
                t.syn() && t.ack(),
                t.sequence_number(),
                t.payload().to_vec(),
            )),
            _ => None,
        };

        // 三次握手由协议栈完成
        let mut syn = Vec::new();
        segment(1000).syn().write(&mut syn, &[]).unwrap();
        host.send(syn).await;
        let server_seq = host.expect(|p| tcp(p).filter(|t| t.0).map(|t| t.1)).await;
        let mut data = Vec::new();
        segment(1001)
            .ack(server_seq.wrapping_add(1))
            .psh()
            .write(&mut data, b"hello")
            .unwrap();
        host.send(data).await;

        // 数据经 direct 出站到回声服务器，再原样回来
        let echoed = host
            .expect(|p| tcp(p).map(|t| t.2).filter(|data| !data.is_empty()))
            .await;
        assert_eq!(echoed, b"hello");
    }
}
