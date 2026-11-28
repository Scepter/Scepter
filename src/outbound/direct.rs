use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::net::{TcpStream, UdpSocket};

use crate::config::{DirectResolveConfig, POLICY, Reuse};
use crate::dial::{self, Dialer, Packet, PacketFuture, PacketRecv, PacketSend};
use crate::dns::{Dns, Late, Purpose, Query, Server};
use crate::session::{Address, Dial};

/// 直连：本机直接连目标。
pub struct Direct {
    /// 拨号时问哪个 DNS 服务器。None = 按分流表查。
    server: Option<Arc<Server>>,
    reuse: Reuse,
    dialer: Dialer,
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
        })
    }

    /// `tag` 是这个出站自己的 tag，DNS 分流表用它判断"哪个出站在问"。
    pub async fn connect(&self, tag: &str, dial: Dial<'_>, dns: &Dns) -> io::Result<TcpStream> {
        match dial.dst {
            Address::Ip(addr) => self.dialer.tcp(*addr).await,
            Address::Domain(domain, port) => {
                let (ips, late) = self.resolve(tag, dial, dns, domain).await?;
                // 所有 IP 一起竞速，不只连命中规则的那个：规则判断的是这个域名该走哪个出站
                self.dialer.tcp_any(&ips, late, *port).await
            }
        }
    }

    /// 建一个 UDP 报文通道。一个通道可以发往很多目标，所以这里不解析，解析在 [`packet_targets`](Self::packet_targets)。
    pub async fn connect_packet(&self, to: Option<SocketAddr>) -> io::Result<Packet> {
        let (socket, dual_stack) = self.dialer.udp_unconnected(to).await?;
        let socket = Arc::new(socket);
        let send = DirectSend {
            socket: socket.clone(),
            dual_stack,
        };
        Ok((Box::new(send), Box::new(DirectRecv { socket })))
    }

    /// UDP flow 可以发往哪些地址。目标是域名时解析一次，按解析结果的顺序（IPv4 在前）。
    /// flow 只用第一个：UDP 没法像 TCP 那样试连，发出去也不知道对方收没收到。
    /// 只有本机明确发不出去时（比如没有 IPv4 网络）才换另一种协议的 IP，见 tunnel/udp/mapping.rs。
    pub async fn packet_targets(
        &self,
        tag: &str,
        dial: Dial<'_>,
        dns: &Dns,
    ) -> io::Result<Vec<Address>> {
        match dial.dst {
            Address::Ip(_) => Ok(vec![dial.dst.clone()]),
            Address::Domain(domain, port) => {
                // 没等到的那种不等了：只用第一个，另一种协议的只在发不出去时才换
                let (ips, _late) = self.resolve(tag, dial, dns, domain).await?;
                Ok(ips
                    .into_iter()
                    .map(|ip| Address::from_ip(ip, *port))
                    .collect())
            }
        }
    }

    /// 拨号前拿到目标域名的 IP：能复用路由时的解析结果就复用，否则按 `resolve` 设置重新解析。
    /// 还会返回重新解析时没等到的那种记录，见 [`Dns::lookup`]。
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
                return Ok((resolved.ips.clone(), None));
            }
        }
        let (resolved, late) = dns.lookup(server, domain).await?;
        Ok((resolved.ips, late))
    }
}

/// 直连报文通道的发送端。两端共用一个没有 connect 的 UDP socket，
/// 能发往任何地址，也能收到任何地址发来的包。
struct DirectSend {
    socket: Arc<UdpSocket>,
    /// 是双栈 socket（见 [`dial::udp_unconnected`]），IPv4 地址要写成 `::ffff:a.b.c.d`。
    dual_stack: bool,
}

impl PacketSend for DirectSend {
    fn send_to(&mut self, buf: &[u8], to: &Address) -> io::Result<()> {
        // 域名在 packet_targets 里已经换成了 IP
        let Address::Ip(addr) = to else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("直连的 UDP 只能发往 IP，{to} 应该先解析"),
            ));
        };
        let addr = match addr.ip() {
            IpAddr::V4(ip) if self.dual_stack => {
                SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), addr.port())
            }
            IpAddr::V6(_) if !self.dual_stack => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("本机不支持 IPv6，发不了 {addr}"),
                ));
            }
            _ => *addr,
        };
        // 不等 socket 可写：发送缓冲满了就丢这个包，见 PacketSend 的约定
        dial::udp_send_now(&self.socket, buf, Some(addr))
    }
}

struct DirectRecv {
    socket: Arc<UdpSocket>,
}

impl PacketRecv for DirectRecv {
    fn recv_from<'a>(&'a mut self, buf: &'a mut [u8]) -> PacketFuture<'a, (usize, Address)> {
        Box::pin(async move {
            loop {
                return match self.socket.recv_from(buf).await {
                    // from_ip 会把双栈 socket 上的 ::ffff:a.b.c.d 换回 IPv4
                    Ok((n, from)) => Ok((n, Address::from_ip(from.ip(), from.port()))),
                    Err(e) if dial::udp_reset(&e) => continue,
                    Err(e) => Err(e),
                };
            }
        })
    }
}
