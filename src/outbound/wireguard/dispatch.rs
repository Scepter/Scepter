//! 解密出来的内层包交给谁：UDP 通道、用户态 TCP、直通的 TUN TCP、ping、对端主动新建的 flow。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use etherparse::{Icmpv4Type, Icmpv6Type, NetSlice, SlicedPacket, TransportSlice};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::budget::Budget;
use crate::dial::OuterRecv;
use crate::outbound::ping::EchoReplyTo;

/// 外层的接收端，归收包任务。
pub(super) enum Inbox {
    Udp(Arc<UdpSocket>),
    Channel(OuterRecv),
}

/// TUN 直通的 TCP 回包交给谁（inbound/tun/through.rs）：TUN 的收包循环。消息是（端点编号，本地端口，内层包）。
pub type TcpReturn = mpsc::Sender<(u64, u16, Vec<u8>)>;

/// UDP 通道收包的一端。
type UdpInbox = mpsc::Sender<Inbound>;

/// UDP 通道里排着的一个回包，带着它占的 `udp-buffer` 预算，取走时还回去。
pub(super) struct Inbound {
    pub(super) from: SocketAddr,
    pub(super) data: Vec<u8>,
    _budget: crate::budget::Permit,
}

/// 内层包的去处。
pub(super) struct Shared {
    /// 端点编号，见 [`TcpReturn`]。
    pub(super) id: u64,
    /// `limits.udp-buffer`：UDP 通道里排着的回包按它占预算。
    pub(super) budget: Budget,
    /// UDP：本地端口 → 通道。
    pub(super) udp: Mutex<HashMap<u16, UdpInbox>>,
    pub(super) next_port: Mutex<u16>,
    /// TCP（TUN 的包级直通、用户态栈）：本地端口 →（交给谁，远端）。不是这个远端发来的不交；
    /// 远端是 None 的是在监听的端口（对端主动连过来，inbound/endpoint.rs），谁发来的都交。
    pub(super) tcp: Mutex<HashMap<u16, (TcpReturn, Option<SocketAddr>)>>,
    /// 发给本端、没有去处的包（对端主动新建的 flow）交给这里（inbound/endpoint.rs），没有就丢。
    pub(super) inbound: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    pub(super) next_tcp_port: Mutex<u16>,
    pub(super) echo: Mutex<EchoTable>,
}

/// 在途的 ping：线上的 Echo ID 由这里分（端点里唯一），占到期限。
#[derive(Default)]
pub(super) struct EchoTable {
    pub(super) by_id: HashMap<u16, EchoSlot>,
    pub(super) order: VecDeque<(u16, Instant, u64)>,
    pub(super) next_id: u16,
    pub(super) next_epoch: u64,
}

pub(super) struct EchoSlot {
    pub(super) epoch: u64,
    pub(super) dst: IpAddr,
    pub(super) reply: Option<EchoReplyTo>,
}

impl EchoTable {
    pub(super) fn expire(&mut self, now: Instant) {
        while let Some(&(id, deadline, epoch)) = self.order.front() {
            if deadline > now {
                break;
            }
            self.order.pop_front();
            if self.by_id.get(&id).is_some_and(|s| s.epoch == epoch) {
                self.by_id.remove(&id);
            }
        }
    }
}

impl Shared {
    /// 一个解密出的内层包：发给本端地址（`local`）的 UDP 交给对应端口的通道，Echo Reply 交给在途的 ping。
    /// 别的（主动发来的新连接、TCP 等）这一版丢掉。
    pub(super) fn dispatch(&self, packet: &[u8], local: Option<IpAddr>) {
        let Ok(sliced) = SlicedPacket::from_ip(packet) else {
            return;
        };
        let (src, dst) = match &sliced.net {
            Some(NetSlice::Ipv4(ip)) => (
                IpAddr::V4(ip.header().source_addr()),
                IpAddr::V4(ip.header().destination_addr()),
            ),
            Some(NetSlice::Ipv6(ip)) => (
                IpAddr::V6(ip.header().source_addr()),
                IpAddr::V6(ip.header().destination_addr()),
            ),
            _ => return,
        };
        if Some(dst) != local {
            return;
        }
        match &sliced.transport {
            Some(TransportSlice::Udp(udp)) => {
                let sender = self
                    .udp
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&udp.destination_port())
                    .cloned();
                match sender {
                    Some(sender) => {
                        self.deliver_udp(
                            &sender,
                            SocketAddr::new(src, udp.source_port()),
                            udp.payload(),
                        );
                    }
                    None => self.inbound(packet),
                }
            }
            Some(TransportSlice::Tcp(tcp)) => {
                let port = tcp.destination_port();
                let back = self
                    .tcp
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&port)
                    .cloned();
                // 先比对远端再拷贝：不是这条连接的远端发来的不收
                let new_connection = tcp.syn() && !tcp.ack() && !tcp.rst();
                match back {
                    // 在监听的端口上的新连接：也要过准入（inbound/endpoint.rs 给它开监听的 socket 再交给协议栈）
                    Some((_, None)) if new_connection => self.inbound(packet),
                    Some((back, remote))
                        if remote.is_none_or(|r| r == SocketAddr::new(src, tcp.source_port())) =>
                    {
                        let _ = back.try_send((self.id, port, packet.to_vec()));
                    }
                    // 没有去处的新连接（对端主动连过来）
                    None if new_connection => self.inbound(packet),
                    _ => {}
                }
            }
            Some(TransportSlice::Icmpv4(icmp)) => match icmp.icmp_type() {
                Icmpv4Type::EchoReply(echo) => self.echo_reply(src, echo.id, icmp.payload()),
                Icmpv4Type::EchoRequest(_) => self.inbound(packet),
                _ => self.path_mtu(packet, dst),
            },
            Some(TransportSlice::Icmpv6(icmp)) => match icmp.icmp_type() {
                Icmpv6Type::EchoReply(echo) => self.echo_reply(src, echo.id, icmp.payload()),
                Icmpv6Type::EchoRequest(_) => self.inbound(packet),
                _ => self.path_mtu(packet, dst),
            },
            _ => {}
        }
    }

    /// 路径 MTU 错误（隧道后面的路由器发来的 Fragmentation Needed / Packet Too Big）：按引用的原包找到发它的
    /// TCP 连接，交给它的去处（TUN 直通换回客户端的样子写回网卡；用户态栈的 smoltcp 不认，忽略）。
    /// 引用的源必须是本端地址、登记的远端必须就是引用的目标（在监听的端口不收）。
    fn path_mtu(&self, packet: &[u8], local: IpAddr) {
        use crate::packet as ip;
        let Some((_, quote)) = ip::path_mtu_error(packet) else {
            return;
        };
        let Some(quoted) = ip::quoted_tcp(&packet[quote]) else {
            return;
        };
        if quoted.src.ip() != local {
            return;
        }
        let port = quoted.src.port();
        let back = self
            .tcp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&port)
            .cloned();
        if let Some((back, Some(remote))) = back
            && remote == quoted.dst
        {
            let _ = back.try_send((self.id, port, packet.to_vec()));
        }
    }

    /// UDP 回包交给通道：先占队列里的位置、再拿 `udp-buffer` 预算（按载荷算，最少
    /// [`crate::budget::MIN_PACKET_CHARGE`]），都有了才复制载荷。队列满了丢；预算不够也丢，记一次拒绝（`udp_buffer_rejects`）。
    pub(super) fn deliver_udp(&self, sender: &UdpInbox, from: SocketAddr, payload: &[u8]) {
        let slot = match sender.try_reserve() {
            Ok(slot) => slot,
            Err(mpsc::error::TrySendError::Full(())) => {
                self.budget.counters.wg_queue_rejects.inc();
                return;
            }
            Err(mpsc::error::TrySendError::Closed(())) => return,
        };
        let Some(budget) = self
            .budget
            .try_take(payload.len().max(crate::budget::MIN_PACKET_CHARGE))
        else {
            return;
        };
        slot.send(Inbound {
            from,
            data: payload.to_vec(),
            _budget: budget,
        });
    }

    /// 交给对端主动新建 flow 的处理（没开就丢）。
    fn inbound(&self, packet: &[u8]) {
        let inbound = self
            .inbound
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(inbound) = inbound {
            let _ = inbound.try_send(packet.to_vec());
        }
    }

    fn echo_reply(&self, from: IpAddr, id: u16, data: &[u8]) {
        let reply = {
            let mut table = self.echo.lock().unwrap_or_else(|e| e.into_inner());
            match table.by_id.get_mut(&id) {
                Some(slot) if slot.dst == from => slot.reply.take(),
                _ => None,
            }
        };
        if let Some(reply) = reply.filter(|r| Instant::now() < r.deadline) {
            reply.deliver(data);
        }
    }
}
