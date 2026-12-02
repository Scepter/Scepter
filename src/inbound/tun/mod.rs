//! TUN 入站：从网卡收原始 IP 包，变成 TCP 连接和 UDP 包交给 Tunnel / UdpSession。
//! 原始包不进入 Tunnel（docs/architecture.md 第 1 节）。
//!
//! - TCP 交给系统自己的协议栈（和 sing-box 的 system 栈一样）：在网卡地址上开一个 TCP 监听，
//!   客户端的包改写成"网卡的下一个地址:转换端口 → 监听"写回网卡，系统回的包再改回去（见 [`nat`]）。
//!   握手、重传、窗口都由系统处理。监听接受连接后按转换端口找回原来的目标，再去连目标，
//!   所以目标连不上时，客户端看到的是"连上后马上断开"。
//! - UDP 不需要协议栈：直接解析，整个网卡共用一个 UdpSession，同一来源发往不同目标的包进同一个映射（EIM）；
//!   回包以实际的发送方为源地址构造好写回网卡，没联系过的地址也照样写（EIF）。
//! - 发往 `system-dns` 地址的 UDP 查询不建映射、不路由，直接交给 DNS 模块（[`UdpSession::submit_dns`]），
//!   和 config::build 加在最前面的隐含 hijack-dns 规则效果一样；TCP 的查询照常经过那条规则。
//! - 收到的分片先重组（[`frag`]），超过 MTU 的 UDP 回包分片写回。ICMP 不处理（ping 不通）。
//! - 写网卡就在收包的任务里等，不单独开写任务：网卡的写几乎不会等，单独的写任务要多一层队列、
//!   每个包多复制一次。写网卡真的卡住时，收包也跟着停，系统会在网卡队列满后丢包，和网卡本身的行为一样。
//!
//! 托管模式（iOS / macOS 的 Network Extension）下网卡由 App 打开，见 [`adopt`]。
//!
//! 网卡上接管哪些 IP 由系统路由表决定。开了 `auto-route` 时内核改路由表，把默认路由指向网卡，
//! 退出时改回来（[`platform::Takeover`]，docs/design/tun.md 第 4 节）。

mod frag;
mod nat;
mod packet;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use ipnet::IpNet;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use self::frag::{Push, Reassembler};
use self::nat::{Flow, Nat};
use self::packet::Proto;
use crate::config::{TunConfig, tun_peer};
use crate::platform::{self, TunDevice};
use crate::session::{Address, Metadata, Network};
use crate::tunnel::{ReplyKind, Tunnel, UdpSession};

/// 网卡刚建好时地址可能还没生效（比如还在做重复地址检测），监听会报"地址不可用"，最多再试几次。
const LISTEN_RETRIES: u32 = 3;
const LISTEN_RETRY_DELAY: Duration = Duration::from_secs(1);

/// 网卡上的一个地址，和在这个地址上接收转发来的 TCP 连接的监听。
pub struct Iface {
    side: Side,
    listener: TcpListener,
}

impl Iface {
    /// `net` 已由 config::build 检查过。
    fn new(net: IpNet, listener: TcpListener) -> io::Result<Self> {
        let side = Side {
            net,
            peer: tun_peer(&net).expect("config::build 检查过"),
            port: listener.local_addr()?.port(),
            nat: Arc::new(Nat::new()),
        };
        Ok(Iface { side, listener })
    }
}

/// 打开网卡、在网卡地址上监听，再按配置改系统设置（路由、DNS、防火墙）。和 `serve` 分开，
/// 是为了让"没有权限"这类错误在启动时就返回。中途失败时，已经做的修改随返回值撤销。
/// `config` 已由 config::build 检查过；开了 `auto-route` 时 `network` 一定有。
#[cfg(desktop)]
pub async fn open(
    config: &TunConfig,
    network: Option<&platform::Network>,
) -> anyhow::Result<(Arc<tun_rs::AsyncDevice>, Vec<Iface>, platform::Takeover)> {
    let tag = &config.tag;
    let address = &config.address;
    let device = platform::open_tun(address, config.mtu()).with_context(|| {
        format!("入站 {tag} 打开 TUN 网卡失败（需要管理员权限，Windows 还要 wintun.dll）")
    })?;
    let device = Arc::new(device);
    #[cfg(target_vendor = "apple")]
    let bind_to = device
        .if_index()
        .with_context(|| format!("入站 {tag} 读取 TUN 网卡序号失败"))?;
    #[cfg(not(target_vendor = "apple"))]
    let bind_to = ();
    let ifaces = listen_all(config, bind_to).await?;
    // 先监听再改路由：路由改好时，转进来的连接已经有地方接
    let takeover = platform::Takeover::new(&device, config, network)
        .with_context(|| format!("入站 {tag} 设置系统路由、DNS 失败"))?;
    let name = device.name().unwrap_or_default();
    tracing::info!(
        "入站 {tag} 打开 TUN 网卡 {name}，地址 {address:?}{}",
        if config.auto_route {
            "，已接管默认路由"
        } else {
            ""
        }
    );
    Ok((device, ifaces, takeover))
}

/// 托管模式：网卡由 App 打开（Network Extension 交来的 fd），路由、DNS 也由 App 设置，
/// 这里只在网卡地址上监听。`config` 已由 config::build 按托管模式检查过。
#[cfg(target_vendor = "apple")]
pub async fn adopt(
    config: &TunConfig,
    fd: std::os::fd::BorrowedFd<'_>,
) -> anyhow::Result<(Arc<tun_rs::AsyncDevice>, Vec<Iface>)> {
    use std::os::fd::AsRawFd;
    let tag = &config.tag;
    // 先确认是 utun 再接管：接管会把 fd 设成非阻塞，副本和调用方的 fd 共用这个设置
    let (name, bind_to) = platform::utun_interface(fd)
        .with_context(|| format!("入站 {tag} 交来的 fd {} 不是 utun 网卡", fd.as_raw_fd()))?;
    let device = platform::adopt_tun(fd).with_context(|| {
        format!(
            "入站 {tag} 接管 App 交来的 TUN 网卡（fd {}）失败",
            fd.as_raw_fd()
        )
    })?;
    let ifaces = listen_all(config, bind_to).await?;
    tracing::info!(
        "入站 {tag} 接管 App 的 TUN 网卡 {name}，地址 {:?}",
        config.address
    );
    Ok((Arc::new(device), ifaces))
}

/// 转发来的 TCP 连接的监听绑在哪块网卡上：Apple 系统上是 TUN 网卡的序号，其他系统不绑。
///
/// Apple 系统上要绑（`IP_BOUND_IF`），和 sing-box 一样（sing-tun 的 `ForwarderBindInterface`）：
/// 不绑的话，iOS 的 Network Extension 里改写后写回网卡的 SYN 得不到回应（真机上只看到客户端不停重传 SYN）。
#[cfg(target_vendor = "apple")]
type BindTo = u32;
#[cfg(not(target_vendor = "apple"))]
type BindTo = ();

/// 在每个网卡地址上监听转发来的 TCP 连接。
async fn listen_all(config: &TunConfig, bind_to: BindTo) -> anyhow::Result<Vec<Iface>> {
    let mut ifaces = Vec::new();
    for &net in &config.address {
        let iface = match listen(net.addr(), bind_to).await {
            Ok(listener) => Iface::new(net, listener),
            Err(e) => Err(e),
        };
        ifaces.push(iface.with_context(|| {
            format!(
                "入站 {} 在网卡地址 {} 上监听 TCP 失败",
                config.tag,
                net.addr()
            )
        })?);
    }
    Ok(ifaces)
}

async fn listen(ip: IpAddr, bind_to: BindTo) -> io::Result<TcpListener> {
    let mut retries = LISTEN_RETRIES;
    loop {
        match bind_listener(ip, bind_to).await {
            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable && retries > 0 => {
                retries -= 1;
                tokio::time::sleep(LISTEN_RETRY_DELAY).await;
            }
            result => return result,
        }
    }
}

/// 在 `ip` 的随机端口上监听，绑在网卡 `if_index` 上。其他设置和 tokio 的 `TcpListener::bind` 一样。
#[cfg(target_vendor = "apple")]
async fn bind_listener(ip: IpAddr, if_index: BindTo) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let addr = SocketAddr::new(ip, 0);
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    let index = std::num::NonZeroU32::new(if_index);
    if ip.is_ipv4() {
        socket.bind_device_by_index_v4(index)?;
    } else {
        socket.bind_device_by_index_v6(index)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

#[cfg(not(target_vendor = "apple"))]
async fn bind_listener(ip: IpAddr, (): BindTo) -> io::Result<TcpListener> {
    TcpListener::bind((ip, 0)).await
}

/// `config` 只用来取 `system-dns` 和 `mtu`。
pub async fn serve<D: TunDevice>(
    config: &TunConfig,
    device: D,
    ifaces: Vec<Iface>,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    let tag: Arc<str> = config.tag.as_str().into();
    let mut sides = Vec::new();
    // 这几件事都一直运行，任何一个结束都说明出错了，整个入站随之结束。
    // 任务归 JoinSet 所有，入站被取消时一起中止
    let mut tasks = JoinSet::new();
    for Iface { side, listener } in ifaces {
        let (peer, nat) = (side.peer, side.nat.clone());
        sides.push(side);
        let (tag, tunnel) = (tag.clone(), tunnel.clone());
        tasks.spawn(tunnel.clone().track(async move {
            let (name, limits) = (tag.clone(), tunnel.clone());
            super::serve_tcp(&name, listener, &limits, move |stream, from| {
                handle_tcp(stream, from, peer, nat.clone(), tag.clone(), tunnel.clone())
            })
            .await
        }));
    }
    let stack = Stack {
        sides,
        system_dns: config.system_dns,
        mtu: config.mtu().into(),
    };
    tasks.spawn(tunnel.track(forward(tag, device, stack, tunnel.clone())));
    tasks.join_next().await.expect("有任务")??;
    bail!("TUN 入站意外结束")
}

/// 网卡在一种 IP 上的设置。
struct Side {
    /// 网卡地址和网段，TCP 监听在网卡地址上。
    net: IpNet,
    /// 网卡地址的下一个，改写后 TCP 包的源地址。
    peer: IpAddr,
    /// TCP 监听的端口。
    port: u16,
    /// 这种 IP 的地址转换表。IPv4、IPv6 各一张，端口各用各的，监听各自按自己的表找回连接。
    nat: Arc<Nat>,
}

/// 决定网卡收到的包怎么处理。
struct Stack {
    sides: Vec<Side>,
    system_dns: bool,
    /// 网卡的 MTU，超过的 UDP 回包分片写回。
    mtu: usize,
}

impl Stack {
    /// `ip` 是不是网卡某个网段的定向广播地址。
    fn is_broadcast(&self, ip: IpAddr) -> bool {
        self.sides.iter().any(|side| match side.net {
            IpNet::V4(net) => net.prefix_len() < 31 && ip == IpAddr::V4(net.broadcast()),
            IpNet::V6(_) => false,
        })
    }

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
            let Some(flow) = side.nat.back(p.dst.port()) else {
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
        let Some(port) = side.nat.forward(flow, p.is_syn(buf)) else {
            return false;
        };
        p.rewrite_tcp(buf, SocketAddr::new(side.peer, port), listener);
        true
    }

    /// `dst` 是不是 `system-dns` 的地址（网卡地址的下一个，53 端口）。发往那里的 UDP 一定是查询，
    /// 不建映射，直接交给 DNS 模块（[`UdpSession::submit_dns`]）。
    fn is_system_dns(&self, dst: SocketAddr) -> bool {
        self.system_dns && dst.port() == 53 && self.sides.iter().any(|s| s.peer == dst.ip())
    }

    /// 发往 `dst` 的包能不能转发。
    ///
    /// 广播、组播、环回、链路本地地址不转发。IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）也不转发：
    /// 系统不会这样发 IPv6 包，它出现在网卡上多半是想绕过上面这些对 IPv4 地址的检查。网卡自己的网段里也没有别的主机：发往那里的包要么是给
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
                a.to_ipv4_mapped().is_some()
                    || a.is_multicast()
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
    tag: Arc<str>,
    device: D,
    stack: Stack,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    let mut session = tunnel.udp_session(tag);
    let mut fragments = Reassembler::default();
    // 回包分片用的标识，依次加一
    let mut fragment_id = 0u32;
    // 收包一直挂着，处理回包时不取消再重来：收包虽然可以取消，但取消一次就要重新等网卡
    let mut receiving = pin!(receive(&device, vec![0u8; u16::MAX.into()]));
    loop {
        tokio::select! {
            (received, mut buf) = &mut receiving => {
                let n = received.context("从 TUN 网卡收包失败")?;
                inbound(&device, &stack, &mut session, &mut fragments, &mut buf[..n]).await;
                receiving.set(receive(&device, buf));
            }
            reply = session.recv() => {
                if reply.kind == ReplyKind::Unreachable {
                    // 网卡网段的定向广播地址发出的包不回（内核不知道网段，这里才查得到）
                    if let (Address::Ip(from), Some(quote)) = (&reply.from, reply.quote())
                        && !stack.is_broadcast(reply.client.ip())
                        && let Some(packet) =
                            packet::unreachable(from.ip(), reply.client.ip(), quote, reply.data())
                    {
                        write(&device, &packet).await;
                    }
                    continue;
                }
                // 写回网卡的包要有源 IP。上游 socks5 回包的地址是域名，或者和客户端不是同一种 IP 时，
                // 构造不出这个包，只能丢
                let packet = match &reply.from {
                    Address::Ip(from) => packet::udp(*from, reply.client, reply.data()),
                    Address::Domain(..) => None,
                };
                let Some(packet) = packet else {
                    tracing::debug!("回包的发送方 {} 没法写回 {}，丢掉", reply.from, reply.client);
                    continue;
                };
                if packet.len() <= stack.mtu {
                    write(&device, &packet).await;
                    continue;
                }
                fragment_id = fragment_id.wrapping_add(1);
                for fragment in frag::split(&packet, stack.mtu, fragment_id) {
                    write(&device, &fragment).await;
                }
            }
        }
    }
}

/// 收一个包，连同缓冲区一起返回，这样收包的 future 不借用缓冲区，可以一直挂着。
async fn receive<D: TunDevice>(device: &D, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
    let received = device.recv(&mut buf).await;
    (received, buf)
}

/// 处理网卡收到的一个包。
async fn inbound<D: TunDevice>(
    device: &D,
    stack: &Stack,
    session: &mut UdpSession,
    fragments: &mut Reassembler,
    buf: &mut [u8],
) {
    let mut whole;
    // 重组出来的包没有原来的首片，拒绝时没法照实引用，不回 ICMP
    let (buf, reassembled) = match fragments.push(buf, Instant::now()) {
        Push::Whole => (buf, false),
        Push::Pending => return,
        Push::Done(packet) => {
            whole = packet;
            (&mut whole[..], true)
        }
    };
    let Some(p) = packet::parse(buf) else {
        tracing::trace!("丢掉一个不支持的包（{} 字节）", buf.len());
        return;
    };
    match p.proto {
        // 重组出来的 TCP 包可能超过 MTU，系统协议栈照样收
        Proto::Tcp => {
            if stack.tcp(&mut buf[..p.len], &p) {
                write(device, &buf[..p.len]).await;
            }
        }
        Proto::Udp => {
            if !stack.allowed(p.dst) {
                return;
            }
            if stack.is_system_dns(p.dst) {
                session.submit_dns(p.src, p.dst, p.payload(buf));
            } else {
                let dst = Address::from_ip(p.dst.ip(), p.dst.port());
                let header = if reassembled {
                    &[][..]
                } else {
                    p.udp_header(buf)
                };
                session.submit_quoted(p.src, dst, header, p.payload(buf));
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
    tag: Arc<str>,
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
    let meta = Metadata::new(tag, Network::Tcp, flow.client, dst);
    // 拒绝时零 linger 关闭：系统发出的 RST 经转换表改回原来的地址、端口写回网卡
    super::relay_tcp(&tunnel, meta, &mut stream).await
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;
    use tokio::sync::{Mutex, mpsc};

    use super::*;
    use crate::config::{self, Config, InboundConfig};

    const TIMEOUT: Duration = Duration::from_secs(5);
    /// 比默认的小，测试里几 KB 的包就要分片。
    const MTU: usize = 1500;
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
        tunnel: Arc<Tunnel>,
    }

    impl Host {
        /// 起一个 TUN 入站（direct 出站、system-dns），`dns` 是上游 DNS 服务器。
        /// 发往 [`REMOTE`] 的连接改成连本机的 `echo`：TUN 不转发发往环回地址的包。
        async fn start(dns: SocketAddr, echo: SocketAddr) -> Self {
            Self::with_limits(dns, echo, "{}").await
        }

        /// 同 [`start`](Self::start)，`limits` 是配置里 limits 的值。
        async fn with_limits(dns: SocketAddr, echo: SocketAddr, limits: &str) -> Self {
            Self::with_config(dns, echo, "", limits).await
        }

        /// 同 [`with_limits`](Self::with_limits)，`rules` 是放在内置改写规则前面的规则（每条后面带逗号）。
        async fn with_config(dns: SocketAddr, echo: SocketAddr, rules: &str, limits: &str) -> Self {
            let text = format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, system-dns: true, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{rules} {{ match: {{ ip-cidr: 192.0.2.1/32 }}, override: '{echo}' }}]
  final: direct
limits: {limits}"
            );
            let mut config = Config::parse(&text).unwrap();
            // 假网卡由测试交给入站，和托管模式一样（桌面模式在 macOS 上不支持 system-dns）
            let tunnel = Arc::new(
                config::build::build_hosted(&config, &Default::default(), &Default::default())
                    .unwrap(),
            );
            let Some(InboundConfig::Tun(config)) = config.inbounds.pop() else {
                unreachable!()
            };
            let (inject, inject_rx) = mpsc::channel(64);
            let (sent_tx, sent) = mpsc::unbounded_channel();
            let device = FakeDevice {
                inject: Mutex::new(inject_rx),
                sent: sent_tx,
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let iface = Iface::new("172.19.0.1/30".parse().unwrap(), listener).unwrap();
            let listener6 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let iface6 = Iface::new("fdfe::1/126".parse().unwrap(), listener6).unwrap();
            let serving = tunnel.clone();
            tokio::spawn(async move { serve(&config, device, vec![iface, iface6], serving).await });
            Host {
                inject,
                sent,
                port,
                tunnel,
            }
        }

        async fn send(&self, packet: Vec<u8>) {
            self.inject.send(packet).await.unwrap();
        }

        /// 等下一个写回网卡的包，原样返回。
        async fn next_raw(&mut self) -> Vec<u8> {
            tokio::time::timeout(TIMEOUT, self.sent.recv())
                .await
                .expect("等不到包")
                .unwrap()
        }

        /// `wait` 内没有写回网卡的包。
        async fn quiet(&mut self, wait: Duration) {
            if let Ok(packet) = tokio::time::timeout(wait, self.sent.recv()).await {
                panic!("不该有包：{packet:?}");
            }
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

    /// 假 DNS：A 查询回答 127.0.0.1，别的类型回答没有记录。
    fn fake_dns(query: &[u8]) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2] |= 0x80;
        // 问题的最后 4 字节是类型和类别
        if query[query.len() - 4..query.len() - 2] == [0, 1] {
            response[7] = 1;
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
        }
        response
    }

    #[test]
    fn allowed() {
        let side = |net: &str, peer: &str| Side {
            net: net.parse().unwrap(),
            peer: peer.parse().unwrap(),
            port: 1,
            nat: Arc::new(Nat::new()),
        };
        let stack = |system_dns| Stack {
            sides: vec![
                side("172.19.0.1/30", "172.19.0.2"),
                side("fdfe::1/126", "fdfe::2"),
            ],
            system_dns,
            mtu: MTU,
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
        // IPv4 映射的 IPv6 地址，不管映射的是什么
        assert!(!on.allowed(addr("[::ffff:1.1.1.1]:443")));
        assert!(!on.allowed(addr("[::ffff:127.0.0.1]:443")));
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

        // 普通 UDP 按路由直连（目标被 override 成了 echo），回包的源地址换回客户端原来的目标，
        // 否则系统认不出这个回包；空包也能来回
        let remote = v4(REMOTE, 7);
        for data in [&b"ping"[..], b""] {
            host.send(udp(client, remote, data)).await;
            let (p, packet) = host.next().await;
            assert_eq!((p.src, p.dst, p.payload(&packet)), (remote, client, data));
        }
    }

    /// 规则拒绝的 UDP：`default` 回 ICMP 端口不可达（引用客户端发的原包），记住的目标再来的包不重新路由，
    /// ICMP 每秒最多一个；`drop` 不回应；同一个映射发往别的目标照常；切到全局模式后不再拒绝。
    #[tokio::test]
    async fn udp_reject() {
        let dns = udp_server(fake_dns).await;
        let echo = udp_server(|data| data.to_vec()).await;
        let mut host = Host::with_config(
            dns,
            echo,
            "{ match: { port: 9 }, action: reject }, { match: { port: 10 }, action: reject, reject: drop },",
            "{}",
        )
        .await;
        let client = v4(CLIENT, 5000);
        let rejected = v4(REMOTE, 9);

        let sent = udp(client, rejected, b"knock");
        host.send(sent.clone()).await;
        let icmp = host.next_raw().await;
        assert_eq!(&icmp[12..16], &REMOTE, "ICMP 从原来的目标发出");
        assert_eq!(&icmp[16..20], &CLIENT);
        assert_eq!((icmp[20], icmp[21]), (3, 3), "端口不可达");
        assert_eq!(&icmp[28..], &sent[..], "引用整个原包");

        // 一秒内重发：直接丢，不回 ICMP
        host.send(sent.clone()).await;
        // drop：不回应
        host.send(udp(client, v4(REMOTE, 10), b"knock")).await;
        host.quiet(Duration::from_millis(300)).await;
        // 同一个映射发往别的目标照常
        let remote = v4(REMOTE, 7);
        host.send(udp(client, remote, b"ping")).await;
        assert_eq!(host.next().await.0.src, remote);

        let stats = host.tunnel.stats();
        assert_eq!(
            (stats.route_rejects, stats.route_drops),
            (2, 1),
            "记住的目标再来不算"
        );
        let page = host.tunnel.connections().read(0, 16, false);
        let info = page
            .connections
            .iter()
            .find(|c| c.destination == rejected.to_string())
            .unwrap();
        assert_eq!(info.reason, Some(crate::tunnel::Reason::Rejected));
        assert_eq!((info.upload, info.download), (0, Some(0)));
        assert_eq!(
            page.connections
                .iter()
                .filter(|c| c.destination == rejected.to_string())
                .count(),
            1
        );

        assert_eq!(
            host.tunnel.stats().udp_buffer,
            0,
            "回过 ICMP 的包不再占预算"
        );
        // 过了一秒再发，再回一个 ICMP，还是不重新路由
        tokio::time::sleep(Duration::from_millis(1100)).await;
        host.send(sent.clone()).await;
        assert_eq!(host.next_raw().await[20], 3);
        assert_eq!(host.tunnel.stats().route_rejects, 2);

        // 全局模式下规则里的拒绝不生效：下一个包就按模式重新路由
        host.tunnel.router().set_mode(crate::mode::Mode::Global);
        host.send(sent).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let page = host.tunnel.connections().read(0, 16, false);
        assert!(
            page.connections
                .iter()
                .any(|c| c.destination == rejected.to_string()
                    && c.rule.as_deref() == Some("mode=global"))
        );
        assert_eq!(host.tunnel.stats().route_rejects, 2);
    }

    /// 被拒绝的目标每个映射最多记 32 个，第 33 个挤掉最早的；从判决起记 10 秒，期间一直发包也不续期。
    #[tokio::test(start_paused = true)]
    async fn udp_reject_memory() {
        let dns = udp_server(fake_dns).await;
        let echo = udp_server(|data| data.to_vec()).await;
        let mut host = Host::with_config(
            dns,
            echo,
            "{ match: { ip-cidr: 198.51.100.0/24 }, action: reject, reject: drop },",
            "{}",
        )
        .await;
        let client = v4(CLIENT, 5000);
        let target = |i: u8| v4([198, 51, 100, i], 443);
        let rejects = |host: &Host| host.tunnel.stats().route_rejects;
        // 让映射处理完：路由是映射的子任务
        let settle = || tokio::time::sleep(Duration::from_millis(50));

        for i in 1..=33 {
            host.send(udp(client, target(i), b"x")).await;
            settle().await;
        }
        assert_eq!(rejects(&host), 33);
        // 第 2 个还记着，第 1 个被挤掉了，要重新判决
        host.send(udp(client, target(2), b"x")).await;
        settle().await;
        assert_eq!(rejects(&host), 33);
        host.send(udp(client, target(1), b"x")).await;
        settle().await;
        assert_eq!(rejects(&host), 34);
        assert_eq!(host.tunnel.stats().udp_buffer, 0, "丢掉的包不占预算");

        // 一直往第 1 个发（每秒一个，映射不会空闲结束），到判决起 10 秒才重新判决
        for _ in 0..9 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            host.send(udp(client, target(1), b"x")).await;
            settle().await;
        }
        assert_eq!(rejects(&host), 34, "不到 10 秒，发包不续期也不重判");
        tokio::time::sleep(Duration::from_secs(1)).await;
        host.send(udp(client, target(1), b"x")).await;
        settle().await;
        assert_eq!(rejects(&host), 35);
        host.quiet(Duration::from_millis(100)).await;
    }

    /// 系统 DNS 的查询不占 UDP 映射：映射名额满了也照样回答，每个查询换源端口也不会占满名额。
    #[tokio::test]
    async fn system_dns_needs_no_mapping() {
        let dns = udp_server(fake_dns).await;
        let echo = udp_server(|data| data.to_vec()).await;
        let mut host = Host::with_limits(dns, echo, "{ udp-mappings: 1 }").await;
        let remote = v4(REMOTE, 7);

        // 唯一的映射名额给了普通 UDP，第二个来源的包丢掉
        host.send(udp(v4(CLIENT, 5000), remote, b"ping")).await;
        assert_eq!(host.next().await.0.src, remote);
        host.send(udp(v4(CLIENT, 5001), remote, b"ping")).await;

        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
        query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
        for port in 6000..6005 {
            let client = v4(CLIENT, port);
            host.send(udp(client, v4(PEER, 53), &query)).await;
            let (p, packet) = host.next().await;
            assert_eq!((p.src, p.dst), (v4(PEER, 53), client));
            assert_eq!(&p.payload(&packet)[..2], &[0, 7]);
        }
        let stats = host.tunnel.stats();
        assert_eq!(stats.udp_mappings, 1);
        assert_eq!(stats.udp_mapping_rejects, 1);
    }

    /// IPv6 的 system-dns 地址一样不建映射；超过 MTU 的应答分片写回，源地址是查询的目标。
    /// 超过客户端能收的大小时换成本地的 TC 应答（docs/design/dns-transport.md 3.2）。
    #[tokio::test]
    async fn system_dns_ipv6_fragmented() {
        // 一个很长的应答：问题后面补 3000 字节（客户端不解析内容，这里只看地址和完整性）
        let dns = udp_server(|query| {
            let mut answer = query.to_vec();
            answer[2] |= 0x80;
            answer.extend_from_slice(&[0; 3000]);
            answer
        })
        .await;
        let echo = udp_server(|data| data.to_vec()).await;
        let mut host = Host::start(dns, echo).await;
        let client: SocketAddr = "[fdfe::1]:5000".parse().unwrap();
        let system_dns: SocketAddr = "[fdfe::2]:53".parse().unwrap();
        // 不带 OPT 的查询只能收 512 字节：拿到本地的 TC 应答（只有头和问题），没有分片
        let mut plain = vec![0, 8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
        plain.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
        host.send(udp(client, system_dns, &plain)).await;
        let (p, packet) = host.next().await;
        assert_eq!((p.src, p.dst), (system_dns, client));
        let answer = p.payload(&packet);
        assert_eq!(&answer[..2], &[0, 8]);
        assert_eq!(answer[2] & 0x82, 0x82, "QR、TC");
        assert_eq!(answer.len(), plain.len());

        // 带 OPT 声明能收 4096 字节：完整的应答分片写回
        let mut query = plain.clone();
        query[1] = 9;
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        host.send(udp(client, system_dns, &query)).await;

        let mut r = Reassembler::default();
        let packet = loop {
            let f = tokio::time::timeout(TIMEOUT, host.sent.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(f.len() <= MTU);
            if let Push::Done(packet) = r.push(&f, Instant::now()) {
                break packet;
            }
        };
        let p = packet::parse(&packet).unwrap();
        assert_eq!((p.src, p.dst), (system_dns, client));
        let answer = p.payload(&packet);
        assert_eq!(
            (&answer[..2], answer.len()),
            (&[0, 9][..], query.len() + 3000)
        );
        assert_eq!(host.tunnel.stats().udp_mappings, 0);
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
        assert_eq!((p.src, p.payload(&packet)), (remote, &b"ping"[..]));
    }

    #[tokio::test]
    async fn udp_fragments() {
        let echo = udp_server(|data| data.to_vec()).await;
        let mut host = Host::start(v4([127, 0, 0, 1], 53), echo).await;
        let (client, remote) = (v4(CLIENT, 5000), v4(REMOTE, 7));
        let data: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();

        // 发出去的分片重组后转发，回包超过 MTU，分片写回
        for f in frag::split(&udp(client, remote, &data), MTU, 1) {
            host.send(f).await;
        }
        let mut r = Reassembler::default();
        let packet = loop {
            let f = tokio::time::timeout(TIMEOUT, host.sent.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(f.len() <= MTU);
            if let Push::Done(packet) = r.push(&f, Instant::now()) {
                break packet;
            }
        };
        let p = packet::parse(&packet).unwrap();
        assert_eq!(
            (p.src, p.dst, p.payload(&packet)),
            (remote, client, &data[..])
        );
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
