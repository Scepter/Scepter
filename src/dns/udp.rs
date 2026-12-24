//! 通过 UDP 向上游服务器发一次查询，等它的应答。

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;

use super::message;
use crate::budget::Budget;
use crate::dial::{self, Dialer, Packet, PacketRecv, PacketSend};
use crate::session::Address;

/// 每次尝试（发送加等应答）最多多久。UDP 可能丢包，超时就重发。
const TIMEOUT: Duration = Duration::from_secs(2);
const ATTEMPTS: u32 = 2;
/// 一次查询最多花多久，见 [`super::Dns`] 里的总时限。
pub const MAX_TIME: Duration = TIMEOUT.saturating_mul(ATTEMPTS);

/// 和查询对不上的包（[`message::check_header`]：ID、问题、操作码）当作伪造或者迟到的包丢掉，继续等。
/// 对上了的：截断（TC）的应答在 `accept_truncated` 为假时返回 `Ok(None)`，由调用方换 TCP 重查；
/// 其余交给 `parse` 检查并解析，它返回 [`io::ErrorKind::InvalidData`] 的包（格式不对）同样丢掉继续等，
/// 返回别的错误说明服务器明确回答了失败，直接返回。
pub async fn exchange<T>(
    dialer: &Dialer,
    server: SocketAddr,
    query: &[u8],
    accept_truncated: bool,
    parse: impl Fn(&[u8]) -> io::Result<T>,
) -> io::Result<Option<T>> {
    // 每次查询用一个新的 socket：本地端口随机，别人更难伪造应答
    let mut channel = Channel::Socket(dialer.udp(server).await?);
    attempts(&mut channel, server, query, accept_truncated, parse).await
}

/// 同 [`exchange`]，但经过 detour 选中的节点的报文通道（[`Packet`]，docs/design/dns-detour.md 第 5 节）。
/// 通道是这次交换独占的，两次发送共用它。回包的来源要是上游的 IP 和端口，再做同样的检查。
/// 发的包用 `budget`（`limits.udp-buffer`）的额度，不够时马上失败。
pub async fn exchange_packet<T>(
    packet: Packet,
    server: SocketAddr,
    query: &[u8],
    accept_truncated: bool,
    budget: &Budget,
    parse: impl Fn(&[u8]) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let (send, recv) = packet;
    let mut channel = Channel::Packet {
        send,
        recv,
        server,
        budget,
        sent: false,
    };
    attempts(&mut channel, server, query, accept_truncated, parse).await
}

/// 一次交换独占的 UDP 通道：本机的 connected socket，或者经过节点的报文通道。
enum Channel<'a> {
    Socket(UdpSocket),
    Packet {
        send: Box<dyn PacketSend>,
        recv: Box<dyn PacketRecv>,
        /// 发往它；别的来源发来的包丢掉。
        server: SocketAddr,
        budget: &'a Budget,
        /// 有没有发出去过（通道接受了）。发出去过的，之后重发申请不到预算就不重发，接着等之前那次的应答。
        sent: bool,
    },
}

impl Channel<'_> {
    async fn send(&mut self, query: &[u8]) -> io::Result<()> {
        match self {
            Channel::Socket(socket) => socket.send(query).await.map(drop),
            Channel::Packet {
                send,
                server,
                budget,
                sent,
                ..
            } => match budget.hold(query) {
                Some(held) => match send.send_to(held, &Address::Ip(*server)) {
                    Ok(()) => {
                        *sent = true;
                        Ok(())
                    }
                    // 一时发不出去（队列满）：等这次尝试超时再重发
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
                    Err(e) => Err(e),
                },
                None if *sent => Ok(()),
                // 一次都没发出去：马上失败。等下去也收不到应答，还占着查询名额（UDP 来的查询自己就占着一份预算）
                None => Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "udp-buffer 的预算不够，发不出 DNS 查询",
                )),
            },
        }
    }

    /// 等到可能有包。流上的通道（trojan）靠收包端推动写出，发完马上进来等。
    async fn ready(&mut self) -> io::Result<()> {
        match self {
            Channel::Socket(socket) => socket.readable().await,
            Channel::Packet { recv, .. } => recv.ready().await,
        }
    }

    /// 不等待地收一个包到 `buf`，返回它的内容。`None`：假就绪、要丢掉的包、不是上游发来的。
    fn try_recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<&'b [u8]>> {
        let received = match self {
            Channel::Socket(socket) => socket.try_recv(buf).map(|n| Some(&buf[..n])),
            Channel::Packet { recv, server, .. } => match recv.try_recv(buf) {
                Ok(Some((range, Address::Ip(from))))
                    if (from.ip().to_canonical(), from.port())
                        == (server.ip().to_canonical(), server.port()) =>
                {
                    Ok(Some(&buf[range]))
                }
                Ok(_) => Ok(None),
                Err(e) => Err(e),
            },
        };
        match received {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            received => received,
        }
    }
}

/// 在 `channel` 上发查询、等应答，每次尝试最多 [`TIMEOUT`]，最多 [`ATTEMPTS`] 次。收包的规则见 [`exchange`]。
async fn attempts<T>(
    channel: &mut Channel<'_>,
    server: SocketAddr,
    query: &[u8],
    accept_truncated: bool,
    parse: impl Fn(&[u8]) -> io::Result<T>,
) -> io::Result<Option<T>> {
    for _ in 0..ATTEMPTS {
        // 发送也算在这次尝试的时限里：发送缓冲满了也不会一直等
        let attempt = async {
            channel.send(query).await?;
            // 连着丢掉了多少个包（ID 对不上、伪造的）：一直有这种包时也要让出，计时器才能及时到期
            let mut discarded = 0;
            loop {
                channel.ready().await?;
                // 收包缓冲用线程共用的那块：查询带 EDNS 时应答可以超过 512 字节，缓冲要按 UDP 最大报文准备，
                // 每个在途查询各分一块的话，并发一高就是好几 MiB
                let received = dial::with_scratch(|buf| {
                    let data = match channel.try_recv(buf) {
                        Ok(Some(data)) => data,
                        Ok(None) => return None,
                        Err(e) => return Some(Err(e)),
                    };
                    // ID、问题对不上的是迟到的旧应答或者伪造的包，丢掉继续等
                    match message::check_header(query, data) {
                        Ok(true) if !accept_truncated => return Some(Ok(None)),
                        Ok(_) => {}
                        Err(_) => return None,
                    }
                    match parse(data).map(Some) {
                        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                            tracing::debug!("丢掉 {server} 发来的错误应答: {e}");
                            None
                        }
                        result => Some(result),
                    }
                });
                match received {
                    Some(result) => return result,
                    None => {
                        discarded += 1;
                        if discarded % dial::READ_BATCH == 0 {
                            tokio::task::yield_now().await;
                        }
                    }
                }
            }
        };
        if let Ok(result) = tokio::time::timeout(TIMEOUT, attempt).await {
            return result;
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("{server} 没有应答"),
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::mpsc;

    use super::*;
    use crate::budget::Held;
    use crate::dial::{PacketFuture, PacketRecv, PacketSend};
    use crate::dns::message::{RecordType, encode_query};

    /// 内存里的报文通道：发出去的记下来，收的从 channel 来。
    struct Send(mpsc::UnboundedSender<Vec<u8>>);
    struct Recv {
        rx: mpsc::UnboundedReceiver<(Vec<u8>, Address)>,
        pending: Option<(Vec<u8>, Address)>,
    }

    impl PacketSend for Send {
        fn send_to(&mut self, packet: Held, _: &Address) -> io::Result<()> {
            let _ = self.0.send(packet.data().to_vec());
            Ok(())
        }
    }

    impl PacketRecv for Recv {
        fn ready(&mut self) -> PacketFuture<'_, ()> {
            Box::pin(async move {
                if self.pending.is_none() {
                    self.pending = Some(self.rx.recv().await.ok_or(io::ErrorKind::BrokenPipe)?);
                }
                Ok(())
            })
        }

        fn try_recv(
            &mut self,
            buf: &mut [u8],
        ) -> io::Result<Option<(std::ops::Range<usize>, Address)>> {
            let (data, from) = self.pending.take().ok_or(io::ErrorKind::WouldBlock)?;
            buf[..data.len()].copy_from_slice(&data);
            Ok(Some((0..data.len(), from)))
        }
    }

    fn budget(bytes: usize) -> Budget {
        Arc::new(crate::budget::ByteBudget::new(bytes))
    }

    fn reply(query: &[u8]) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] |= 0x80;
        r
    }

    /// 回包的来源要是上游的 IP 和端口：问题、ID 都对但端口不对的丢掉，接着等对的。
    #[tokio::test]
    async fn packet_checks_source() {
        let server: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let query = encode_query(0x4242, "a.test", RecordType::A).unwrap();
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let (tx, rx) = mpsc::unbounded_channel();
        let packet: Packet = (
            Box::new(Send(sent_tx)),
            Box::new(Recv { rx, pending: None }),
        );
        let wrong = Address::Ip("192.0.2.53:54".parse().unwrap());
        let mut marked = reply(&query);
        marked[3] = 0x01;
        tx.send((marked, wrong)).unwrap();
        tx.send((reply(&query), Address::Ip(server))).unwrap();
        let got = exchange_packet(packet, server, &query, false, &budget(4096), |r| {
            Ok(r.to_vec())
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got[3], 0, "端口不对的那个被丢掉了");
        assert_eq!(sent.recv().await.unwrap(), query);
    }

    /// 预算不够：马上失败，不等到超时。
    #[tokio::test(start_paused = true)]
    async fn packet_budget_exhausted() {
        let server: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let query = encode_query(1, "a.test", RecordType::A).unwrap();
        let (sent_tx, _sent) = mpsc::unbounded_channel();
        let (_tx, rx) = mpsc::unbounded_channel();
        let packet: Packet = (
            Box::new(Send(sent_tx)),
            Box::new(Recv { rx, pending: None }),
        );
        let started = tokio::time::Instant::now();
        let e = exchange_packet(
            packet,
            server,
            &query,
            false,
            &budget(4),
            |r| Ok(r.to_vec()),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(e.kind(), io::ErrorKind::OutOfMemory);
        assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    }
}
