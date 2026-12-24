//! 端点的 UDP 通道：占一个内层端口，直接构造、解析内层的 IP 包，不经过用户态协议栈。

use std::io;
use std::net::IpAddr;
use std::ops::Range;
use std::sync::Arc;

use etherparse::PacketBuilder;
use tokio::sync::mpsc;

use super::WireGuard;
use super::dispatch::Inbound;
use super::running::Run;
use crate::budget::Held;
use crate::dial::{PacketFuture, PacketRecv, PacketSend};
use crate::outbound::ping::would_block;
use crate::session::Address;

/// 每个 UDP 通道最多排几个还没取走的回包，满了丢。排着的包还占 `udp-buffer` 预算（[`Shared::deliver_udp`]），
/// 所有通道加起来有界；不排得更深：预算是所有通道共用的，一个卡住的通道排得越多，别的通道越容易拿不到预算。
pub(super) const CHANNEL_QUEUE: usize = 64;

/// 一个 UDP 通道占着的本地端口，两端都没了才还。
pub(super) struct PortOwner {
    pub(super) wg: Arc<WireGuard>,
    pub(super) port: u16,
    /// 登记的通道（弱引用，不让它一直开着）：换网清表后端口可能分给了别人，不是自己的不删。
    pub(super) tx: mpsc::WeakSender<Inbound>,
}

impl Drop for PortOwner {
    fn drop(&mut self) {
        let mut udp = self.wg.shared.udp.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = self.tx.upgrade()
            && udp.get(&self.port).is_some_and(|t| t.same_channel(&tx))
        {
            udp.remove(&self.port);
        }
    }
}

pub(super) struct UdpSend {
    pub(super) wg: Arc<WireGuard>,
    pub(super) port: u16,
    /// 登记时的那次运行：换网、外层断了以后这个端口不再归它（回包不会交回来），不再发，也不借之后新的运行发。
    pub(super) run: Run,
    pub(super) _owner: Arc<PortOwner>,
}

impl PacketSend for UdpSend {
    fn send_to(&mut self, packet: Held, to: &Address) -> io::Result<()> {
        // 域名在 packet_targets 里已经换成了 IP
        let Address::Ip(to) = to else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("WireGuard 的 UDP 只能发往 IP，{to} 应该先解析"),
            ));
        };
        let src = self.wg.local_for(to.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("WireGuard {} 没有这种 IP 的地址", self.wg.tag),
            )
        })?;
        let builder = match (src, to.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => PacketBuilder::ipv4(s.octets(), d.octets(), 64),
            (IpAddr::V6(s), IpAddr::V6(d)) => PacketBuilder::ipv6(s.octets(), d.octets(), 64),
            _ => unreachable!("local_for 按目标的种类选的"),
        }
        .udp(self.port, to.port());
        let size = builder.size(packet.data().len());
        // 内层包不分片：超过 MTU 的丢掉（QUIC、DNS 都会自己控制大小）
        if size > self.wg.mtu {
            return Err(would_block("UDP 包超过 WireGuard 的 MTU"));
        }
        let mut inner = Vec::with_capacity(size);
        builder
            .write(&mut inner, packet.data())
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.run.send_ip(&inner)
    }
}

pub(super) struct UdpRecv {
    pub(super) rx: mpsc::Receiver<Inbound>,
    /// `ready` 取出来、还没被 `try_recv` 拿走的包。
    pub(super) next: Option<Inbound>,
    pub(super) _owner: Arc<PortOwner>,
}

impl PacketRecv for UdpRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(async move {
            if self.next.is_none() {
                self.next = Some(self.rx.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard 通道关了")
                })?);
            }
            Ok(())
        })
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        let Inbound { from, data, .. } = match self.next.take() {
            Some(next) => next,
            None => match self.rx.try_recv() {
                Ok(next) => next,
                Err(mpsc::error::TryRecvError::Empty) => {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WireGuard 通道关了",
                    ));
                }
            },
        };
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(Some((0..n, Address::from_ip(from.ip(), from.port()))))
    }
}
