use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;

use socket2::SockRef;
use tokio::net::{TcpStream, UdpSocket};

use crate::config::{DirectResolveConfig, POLICY, Reuse};
use crate::dial::{self, Dialer, Held, Packet, PacketFuture, PacketRecv, PacketSend};
use crate::dns::{self, Dns, Late, Purpose, Query, Server};
use crate::outbound::EchoBackend;
#[cfg(unix)]
use crate::outbound::ping::Pinger;
use crate::session::{Address, Dial};

/// 直连：本机直接连目标。
pub struct Direct {
    /// 拨号时问哪个 DNS 服务器。None = 按分流表查。
    server: Option<Arc<Server>>,
    reuse: Reuse,
    dialer: Dialer,
    /// ping（docs/design/icmp.md 第 5 节），第一次用时才建 socket。Windows 上还没有。
    #[cfg(unix)]
    pinger: Arc<Pinger>,
}

impl Direct {
    pub fn new(config: &DirectResolveConfig, dns: &Dns, dialer: &Dialer) -> anyhow::Result<Self> {
        let server = match config.server.as_str() {
            POLICY => None,
            tag => Some(dns.server(tag)?),
        };
        Ok(Direct {
            server,
            reuse: config.reuse,
            dialer: dialer.clone(),
            #[cfg(unix)]
            pinger: Arc::new(Pinger::new(dialer)),
        })
    }

    /// `tag` 是这个出站自己的 tag，DNS 分流表用它判断"哪个出站在问"。
    /// 不连这个实例自己入站监听的地址（会连回自己，见 [`Dialer::own_listener`]）。
    pub async fn connect(&self, tag: &str, dial: Dial<'_>, dns: &Dns) -> io::Result<TcpStream> {
        match dial.dst {
            Address::Ip(addr) => {
                self.not_own(*addr)?;
                self.dialer.tcp(*addr).await
            }
            Address::Domain(domain, port) => {
                let (mut ips, late) = self.resolve(tag, dial, dns, domain).await?;
                let port = *port;
                self.drop_own(&mut ips, port);
                // 晚到的那种也一样去掉
                let late = late.map(|late| {
                    let dialer = self.dialer.clone();
                    Box::pin(async move {
                        let mut ips = late.await;
                        ips.retain(|ip| !dialer.own_listener(SocketAddr::new(*ip, port)));
                        ips
                    }) as Late
                });
                if ips.is_empty() && late.is_none() {
                    return Err(loops_back(&format!("{domain}:{port} 解析到的地址")));
                }
                // 所有 IP 一起竞速，不只连命中规则的那个：规则判断的是这个域名该走哪个出站
                self.dialer.tcp_any(&ips, late, port).await
            }
        }
    }

    /// `to` 是这个实例自己入站监听的地址时报错，见 [`Dialer::own_listener`]。
    fn not_own(&self, to: SocketAddr) -> io::Result<()> {
        match self.dialer.own_listener(to) {
            true => Err(loops_back(&to.to_string())),
            false => Ok(()),
        }
    }

    /// 去掉解析结果里这个实例自己入站监听的地址。
    fn drop_own(&self, ips: &mut Vec<IpAddr>, port: u16) {
        ips.retain(|ip| !self.dialer.own_listener(SocketAddr::new(*ip, port)));
    }

    /// 建一个 UDP 报文通道。一个通道可以发往很多目标，所以这里不解析，解析在 [`packet_targets`](Self::packet_targets)。
    ///
    /// `to` 是通道只发往的那个地址（独占的 flow、经 direct 的 socks5 中继和 DNS 上游），这时 socket connect 到它：
    /// 内核只收它发来的包。否则知道或者猜到这个端口的任何主机都能往里发包，独占通道上的回包还会被
    /// 改写成客户端原来的目标交给客户端，等于让人冒充那个目标。共用的通道（`to` 是 None）不 connect，
    /// 谁发来的都收（EIF，见 tunnel/udp/mapping.rs）。
    pub async fn connect_packet(&self, to: Option<SocketAddr>) -> io::Result<Packet> {
        let (socket, dual_stack) = self.dialer.udp_unconnected(to).await?;
        let socket = Arc::new(socket);
        let mut send = DirectSend {
            socket: socket.clone(),
            dual_stack,
            connected: to.is_some(),
            peer: None,
        };
        // 现在连不上（比如本机没有这种协议的网络）不算失败：第一个包发出去时再连，
        // 发不出去时 flow 会换另一种协议的地址（见 tunnel/udp/mapping.rs），跟着连那个
        if let Some(to) = to
            && let Err(e) = send.connect(to)
        {
            tracing::debug!("UDP 通道 connect {to} 失败，发包时再连: {e}");
        }
        Ok((Box::new(send), Box::new(DirectRecv { socket })))
    }

    /// UDP flow 可以发往哪些地址。目标是域名时解析一次，按解析结果的顺序（IPv4 在前）。
    /// flow 只用第一个：UDP 没法像 TCP 那样试连，发出去也不知道对方收没收到。
    /// 只有本机明确发不出去时（比如没有 IPv4 网络）才换另一种协议的 IP，见 tunnel/udp/mapping.rs。
    /// 和 TCP 一样不发往这个实例自己入站监听的地址：flow 建不起来，路由失败的原因里写着为什么。
    pub async fn packet_targets(
        &self,
        tag: &str,
        dial: Dial<'_>,
        dns: &Dns,
    ) -> io::Result<Vec<Address>> {
        match dial.dst {
            Address::Ip(addr) => {
                self.not_own(*addr)?;
                Ok(vec![dial.dst.clone()])
            }
            Address::Domain(domain, port) => {
                let (mut ips, late) = self.resolve(tag, dial, dns, domain).await?;
                // 另一种协议的 IP 只在发不出去时才换（见 tunnel/udp/mapping.rs），但要先有它才能换：
                // 没等到的那种再等一小会儿（和 Dns::lookup 一样），等不到就算了
                if let Some(late) = late
                    && let Ok(more) = tokio::time::timeout(dns::LATE_FAMILY_WAIT, late).await
                {
                    ips.extend(more);
                    // 和解析结果一样 IPv4 在前（补查的可能是 A）
                    ips.sort_by_key(|ip| ip.is_ipv6());
                }
                self.drop_own(&mut ips, *port);
                if ips.is_empty() {
                    return Err(loops_back(&format!("{domain}:{port} 解析到的地址")));
                }
                Ok(ips
                    .into_iter()
                    .map(|ip| Address::from_ip(ip, *port))
                    .collect())
            }
        }
    }

    /// ping 的后端。这个平台还不能 ping 时是原因。
    pub fn pinger(&self) -> Result<Arc<dyn EchoBackend>, &'static str> {
        #[cfg(unix)]
        return Ok(self.pinger.clone());
        #[cfg(not(unix))]
        Err("这个平台上 direct 还不能 ping")
    }

    /// ping 一个域名（fake-ip 换回的）时实际 ping 哪个 IP：和客户端 ping 的假 IP **同一种**（`v6`）。
    /// 解析设置和拨号一样（`resolve`）；需要的那种晚到时一直等它（受调用方的时限约束），
    /// 不像 UDP 那样只再等一小会儿：另一种先到不能拿来用（docs/design/icmp.md 第 4 节）。
    pub async fn echo_target(
        &self,
        tag: &str,
        dial: Dial<'_>,
        dns: &Dns,
        v6: bool,
    ) -> io::Result<IpAddr> {
        let domain = match dial.dst {
            Address::Ip(addr) => return Ok(addr.ip()),
            Address::Domain(domain, _) => domain,
        };
        let (ips, late) = self.resolve(tag, dial, dns, domain).await?;
        if let Some(ip) = ips.into_iter().find(|ip| ip.is_ipv6() == v6) {
            return Ok(ip);
        }
        if let Some(late) = late
            && let Some(ip) = late.await.into_iter().find(|ip| ip.is_ipv6() == v6)
        {
            return Ok(ip);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{domain} 没有 {} 地址", if v6 { "IPv6" } else { "IPv4" }),
        ))
    }

    /// 拨号前拿到目标域名的 IP：能复用路由时的解析结果就复用，否则按 `resolve` 设置重新解析。
    /// 还会返回没等到的那种记录：重新解析时没等到的（见 [`Dns::lookup`]），或者复用时路由没查的那种
    /// （路由只查规则用得到的地址族，见 [`Resolved::missing`](crate::dns::Resolved::missing)）。
    async fn resolve(
        &self,
        tag: &str,
        dial: Dial<'_>,
        dns: &Dns,
        domain: &str,
    ) -> io::Result<(Vec<IpAddr>, Option<Late>)> {
        let query = Query {
            domain,
            inbound: dial.inbound,
            purpose: Purpose::Dial(tag),
            qtype: None,
        };
        // 先算出"这次该问谁"，再和路由时的 resolved_by 比较
        let server = match &self.server {
            Some(server) => server,
            None => dns.pick(&query),
        };
        if let Some(resolved) = dial.resolved {
            let reuse = match self.reuse {
                Reuse::Always => true,
                Reuse::Never => false,
                Reuse::SameUpstream => Arc::ptr_eq(&resolved.server, server),
            };
            if reuse {
                tracing::debug!("{domain} 复用路由时 @{} 的解析结果", resolved.server.tag);
                // 缺的那种问路由时的服务器，不在一份结果里混进两个服务器的回答
                let late = resolved
                    .missing
                    .map(|rtype| dns.late(resolved, domain, rtype));
                if !resolved.ips.is_empty() {
                    return Ok((resolved.ips.clone(), late));
                }
                // 路由查的那种没有记录：只能等补查的那种
                if let Some(late) = late {
                    let ips = late.await;
                    if !ips.is_empty() {
                        return Ok((ips, None));
                    }
                }
                // 路由时的服务器什么都没给，照常解析（Always 也一样：总不能拿空结果去连）
            }
        }
        let (resolved, late) = dns.lookup(server, domain).await?;
        Ok((resolved.ips, late))
    }
}

/// 目标是这个实例自己入站监听的地址：直连过去就是连回自己（direct 入站的目标就是它自己的监听地址），不连。
fn loops_back(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        format!(
            "{what} 是内核自己入站的监听地址，直连会连回自己，不连（direct 入站的流量要靠规则劫持或者 override 改写目标）"
        ),
    )
}

/// 直连报文通道的发送端。两端共用一个 UDP socket：共用的通道不 connect，能发往任何地址，
/// 也能收到任何地址发来的包；只发往一个地址的通道 connect 到它（见 [`Direct::connect_packet`]）。
struct DirectSend {
    socket: Arc<UdpSocket>,
    /// 是双栈 socket（见 [`dial::udp_unconnected`]），IPv4 地址要写成 `::ffff:a.b.c.d`。
    dual_stack: bool,
    /// 只发往一个地址：socket connect 到它，发往别的地址时（独占的 flow 换了另一种协议的地址）改连那个。
    connected: bool,
    /// 现在 connect 着的地址（socket 上的写法）。
    peer: Option<SocketAddr>,
}

impl DirectSend {
    /// `to` 在这个 socket 上的写法：双栈时 IPv4 写成 `::ffff:a.b.c.d`；IPv4 的 socket 发不了 IPv6。
    fn socket_addr(&self, to: SocketAddr) -> io::Result<SocketAddr> {
        match to.ip() {
            IpAddr::V4(ip) if self.dual_stack => {
                Ok(SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), to.port()))
            }
            IpAddr::V6(_) if !self.dual_stack => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("本机不支持 IPv6，发不了 {to}"),
            )),
            _ => Ok(to),
        }
    }

    /// connect 到 `to`，之后只收它发来的包。UDP 的 connect 不发包，只是记下对方、挑好路由，马上返回。
    fn connect(&mut self, to: SocketAddr) -> io::Result<()> {
        let addr = self.socket_addr(to)?;
        SockRef::from(&*self.socket).connect(&addr.into())?;
        self.peer = Some(addr);
        Ok(())
    }
}

impl PacketSend for DirectSend {
    fn send_to(&mut self, packet: Held, to: &Address) -> io::Result<()> {
        // 域名在 packet_targets 里已经换成了 IP
        let Address::Ip(to) = to else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("直连的 UDP 只能发往 IP，{to} 应该先解析"),
            ));
        };
        // 不等 socket 可写：发送缓冲满了就丢这个包，见 PacketSend 的约定
        if !self.connected {
            return dial::udp_send_now(&self.socket, packet.data(), Some(self.socket_addr(*to)?));
        }
        if self.peer != Some(self.socket_addr(*to)?) {
            self.connect(*to)?;
        }
        dial::udp_send_now(&self.socket, packet.data(), None)
    }
}

struct DirectRecv {
    socket: Arc<UdpSocket>,
}

impl PacketRecv for DirectRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(self.socket.readable())
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        match self.socket.try_recv_from(buf) {
            // from_ip 会把双栈 socket 上的 ::ffff:a.b.c.d 换回 IPv4
            Ok((n, from)) => Ok(Some((0..n, Address::from_ip(from.ip(), from.port())))),
            // 之前发出的包被对方拒绝（ICMP 端口不可达），报在下一次收包上：Windows 上什么 socket 都这样，
            // 别的系统只有 connect 过的。只是那个包没送到，不是通道坏了
            Err(e) if dial::udp_reset(&e) || e.kind() == io::ErrorKind::ConnectionRefused => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 接收端：没有包时 WouldBlock，空包也是包，发送方的地址原样给出。
    #[tokio::test]
    async fn packet_recv() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let local = socket.local_addr().unwrap();
        let mut recv = DirectRecv { socket };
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
    async fn next(recv: &mut Box<dyn PacketRecv>) -> (Vec<u8>, Address) {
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

    /// 只发往一个地址的通道 connect 到它：别的地址发来的包收不到（不会被当成它的回包）；
    /// 发往另一个地址时（独占的 flow 换了另一种协议的地址）改连那个，之后只收那个地址的包。
    #[tokio::test]
    async fn single_target_channel_is_connected() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
        let config = crate::config::Config::parse(text).unwrap();
        let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
        let direct =
            Direct::new(&DirectResolveConfig::default(), &dns, &Dialer::default()).unwrap();
        let budget = Arc::new(dial::ByteBudget::new(1 << 20));
        let held = |data: &[u8]| Held::new(&budget, data).unwrap();
        let local = || async { UdpSocket::bind("127.0.0.1:0").await.unwrap() };
        let (target, other, stranger) = (local().await, local().await, local().await);
        let addr = |s: &UdpSocket| s.local_addr().unwrap();

        let (mut send, mut recv) = direct.connect_packet(Some(addr(&target))).await.unwrap();
        send.send_to(held(b"hi"), &Address::Ip(addr(&target)))
            .unwrap();
        let mut buf = [0u8; 16];
        let (_, channel) = target.recv_from(&mut buf).await.unwrap();
        // 陌生地址先发，目标后发：只收到目标的
        stranger.send_to(b"spoof", channel).await.unwrap();
        target.send_to(b"reply", channel).await.unwrap();
        assert_eq!(
            next(&mut recv).await,
            (b"reply".to_vec(), Address::Ip(addr(&target)))
        );

        // 改发往另一个地址：改连它，原来的目标再发来的也收不到了
        send.send_to(held(b"again"), &Address::Ip(addr(&other)))
            .unwrap();
        let (n, _) = other.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"again");
        target.send_to(b"old", channel).await.unwrap();
        other.send_to(b"back", channel).await.unwrap();
        assert_eq!(
            next(&mut recv).await,
            (b"back".to_vec(), Address::Ip(addr(&other)))
        );
    }
}
