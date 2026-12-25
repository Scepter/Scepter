use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::dial;
use crate::protocol::socks5;
use crate::route::RejectMethod;
use crate::session::{Address, Metadata, Network};
use crate::tunnel::{Live, Reply, ReplyKind};
use crate::udp_stats::UdpCounters;

/// 从连上来到读出目标地址，最多等多久。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 客户端的请求。
enum Request {
    Connect(Address),
    /// UDP ASSOCIATE。请求里的地址是客户端打算从哪发包，常常填 0.0.0.0:0（不知道时 RFC 要求这样填），
    /// 而且客户端在 NAT 后面时端口会变，所以用不上，不保留。
    UdpAssociate,
}

pub async fn bind(tag: &str, listen: SocketAddr) -> anyhow::Result<TcpListener> {
    let listener = super::bind_tcp(tag, listen).await?;
    tracing::info!("入站 {tag} 监听 {listen}");
    Ok(listener)
}

/// socks5 入站（只支持无认证；CONNECT 和 UDP ASSOCIATE）。
pub async fn serve(tag: Arc<str>, listener: TcpListener, live: Arc<Live>) -> anyhow::Result<()> {
    super::serve_tcp(&tag, listener, live.shared(), |stream, peer| {
        handle(stream, peer, tag.clone(), live.clone())
    })
    .await
}

async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: Arc<str>,
    live: Arc<Live>,
) -> anyhow::Result<()> {
    // 握手阶段要有时间限制：否则客户端连上来一个字节都不发，就能一直占着这个连接
    let request = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut stream))
        .await
        .context("握手超时")??;
    let dst = match request {
        Request::Connect(dst) => dst,
        Request::UdpAssociate => return associate(stream, peer, tag, live).await,
    };

    // 3. 交给 Tunnel：路由、出站、连接。连上之后才回复成功
    let tunnel = live.current();
    let mut meta = Metadata::new(tag, Network::Tcp, peer, dst);
    let target = match tunnel.connect(&mut meta).await {
        Ok(target) => target,
        Err(e) => {
            reply(&mut stream, failure_reply(&e), &unspecified()).await?;
            return Err(e.into());
        }
    };
    match target.rejected() {
        None => reply(&mut stream, socks5::REPLY_SUCCEEDED, &unspecified()).await?,
        // 被规则拒绝：`default` 明确回复"规则不允许"后关闭；`drop` 不回复，由 serve 挂到上限
        Some(RejectMethod::Default) => {
            reply(&mut stream, socks5::REPLY_NOT_ALLOWED, &unspecified()).await?
        }
        Some(RejectMethod::Drop) => {}
    }

    // 4. 之后的转发由 Tunnel 负责（拒绝的也交给它，记账、等待都在那里）
    let served = tunnel.serve(&mut meta, target, &mut stream).await;
    super::reset_if_needed(&stream, served).await?;
    Ok(())
}

/// UDP ASSOCIATE：给这个客户端开一个 UDP 端口，在上面收发带 socks5 包头的 UDP 包。
/// TCP 控制连接一断，这个关联和它的所有 flow 就结束（RFC 1928 第 7 节）。
/// 客户端 [`udp_timeout`](crate::tunnel::Tunnel::udp_timeout) 没发 UDP 包（包括一直不发第一个包）
/// 也结束：这时它的映射都已经过期了，留着关联只是白占端口。只算客户端发的包，原因同映射。
async fn associate(
    mut control: TcpStream,
    peer: SocketAddr,
    tag: Arc<str>,
    live: Arc<Live>,
) -> anyhow::Result<()> {
    // 绑在控制连接的本地 IP 上：入站监听 0.0.0.0 时，
    // 回复给客户端的必须是一个它连得上的具体地址
    let local = control.local_addr()?;
    let socket = match UdpSocket::bind((local.ip(), 0)).await {
        Ok(socket) => socket,
        Err(e) => {
            reply(&mut control, socks5::REPLY_GENERAL_FAILURE, &unspecified()).await?;
            return Err(e).context("开 UDP 端口失败");
        }
    };
    dial::configure_udp(&socket);
    let bound = socket.local_addr()?;
    reply(
        &mut control,
        socks5::REPLY_SUCCEEDED,
        &Address::from_ip(bound.ip(), bound.port()),
    )
    .await?;
    tracing::debug!("{peer} 的 UDP 关联在 {bound}");

    let client_ip = peer.ip().to_canonical();
    let mut session = live.udp_session(tag);
    let counters = live.shared().udp_counters();
    let mut packet = Vec::new();
    let mut control_buf = [0u8; 64];
    let timeout = live.current().udp_timeout();
    let idle = tokio::time::sleep(timeout);
    tokio::pin!(idle);
    loop {
        // 等任意一边就绪；醒来后两个方向各处理一批（见下面），不管是被哪边唤醒的
        let mut readable = false;
        tokio::select! {
            () = &mut idle => bail!("UDP 关联空闲超时"),
            // 控制连接上不该再有数据，有也丢掉；读到结束或出错就结束关联
            read = control.read(&mut control_buf) => match read {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            },
            reply = session.recv() => send_reply(&socket, &mut packet, reply, counters),
            ready = socket.readable() => {
                ready?;
                readable = true;
            }
        }
        // 两个方向一样按批处理：只照顾一边的话过载时另一边饿死。只处理客户端的包时回包排满丢掉
        // （客户端 1.8 Gbps 时只回了 0.27）；只先发回包时，回包一个个来的协议（trojan）总在被回包唤醒，
        // 客户端的包在内核里溢出
        session.drain_replies(dial::READ_BATCH, |reply| {
            send_reply(&socket, &mut packet, reply, counters)
        });
        if !readable && !dial::recv_ready(&socket) {
            continue;
        }
        let mut active = false;
        let received = dial::drain_udp(&socket, dial::READ_BATCH, |data, source| {
            counters.socks_received.inc();
            // 只收这个客户端的包，否则谁都能借这个端口往外发。端口不校验，原因见 Request
            if source.ip().to_canonical() != client_ip {
                counters.socks_invalid.inc();
                tracing::debug!("丢掉 {source} 发来的包：不是 {peer}");
                return;
            }
            match socks5::decode_udp(data) {
                Ok((dst, start)) => {
                    session.submit(source, dst, &data[start..]);
                    active = true;
                }
                Err(e) => {
                    counters.socks_invalid.inc();
                    tracing::debug!("丢掉 {source} 发来的坏包: {e}");
                }
            }
        })?;
        if active {
            idle.as_mut().reset(Instant::now() + timeout);
        }
        // 收满一批可能还有：让出一次，socket 一直可读时也不霸占这个线程
        if received == dial::READ_BATCH {
            tokio::task::yield_now().await;
        }
    }
}

/// 拼回包的缓冲平时最多留多大：普通大小的包（以太网 MTU 以内，加上 socks5 包头）都放得下。
/// 偶尔来一个大包时缓冲临时长大，发完就缩回来，不在关联结束前一直占着（最大约 64 KiB）。
const KEEP_REPLY_CAPACITY: usize = 4 * 1024;

/// 发回一个回包。socks5 没有逐包的失败回复（也不会收到：这里交的包不带原包包头）。
fn send_reply(socket: &UdpSocket, packet: &mut Vec<u8>, reply: Reply, counters: &UdpCounters) {
    if reply.kind != ReplyKind::Data {
        return;
    }
    send_to_client(
        socket,
        packet,
        reply.client,
        &reply.from,
        reply.data(),
        counters,
    );
}

/// 给 `data` 加上 socks5 的 UDP 包头（发送方是 `from`），在 `packet` 里拼好，发给客户端。
fn send_to_client(
    socket: &UdpSocket,
    packet: &mut Vec<u8>,
    client: SocketAddr,
    from: &Address,
    data: &[u8],
    counters: &UdpCounters,
) {
    // 编不进 socks5 的回包（来源是超过 255 字节的域名）只丢这一个，关联照常
    if let Err(e) = socks5::encode_udp(packet, from, data) {
        counters.client_send_failures.inc();
        tracing::debug!("回包编不成 socks5: {e}");
        return;
    }
    super::send_udp_reply(socket, client, packet, counters);
    if packet.capacity() > KEEP_REPLY_CAPACITY {
        packet.clear();
        packet.shrink_to(KEEP_REPLY_CAPACITY);
    }
}

/// 握手并读出客户端的请求。
async fn handshake(stream: &mut TcpStream) -> anyhow::Result<Request> {
    // 1. 协商认证方式：VER NMETHODS METHODS...
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != socks5::VERSION {
        bail!("不是 socks5（版本号 {}）", head[0]);
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&socks5::METHOD_NO_AUTH) {
        stream
            .write_all(&[socks5::VERSION, socks5::METHOD_NONE_ACCEPTABLE])
            .await?;
        bail!("客户端不支持无认证");
    }
    stream
        .write_all(&[socks5::VERSION, socks5::METHOD_NO_AUTH])
        .await?;

    // 2. 请求：VER CMD RSV + 目标地址。先检查固定的头部，再读变长的地址
    let mut req = [0u8; 3];
    stream.read_exact(&mut req).await?;
    if req[0] != socks5::VERSION || req[2] != 0 {
        bail!("请求头不合法: {req:?}");
    }
    let request: fn(Address) -> Request = match req[1] {
        socks5::CMD_CONNECT => Request::Connect,
        socks5::CMD_UDP_ASSOCIATE => |_| Request::UdpAssociate,
        // BIND(2) 暂不支持
        cmd => {
            reply(stream, socks5::REPLY_COMMAND_NOT_SUPPORTED, &unspecified()).await?;
            bail!("不支持的命令 {cmd}");
        }
    };
    match socks5::read_addr(stream).await {
        Ok(addr) => Ok(request(addr)),
        // 不认识的地址类型要明确回复（RFC 1928 第 6 节），客户端才知道不是网络问题
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
            reply(
                stream,
                socks5::REPLY_ADDRESS_TYPE_NOT_SUPPORTED,
                &unspecified(),
            )
            .await?;
            Err(e.into())
        }
        Err(e) => Err(e.into()),
    }
}

/// 回复：VER REP RSV + 绑定地址。
/// 连接失败时回复的错误码（RFC 1928 第 6 节）：能看出是连目标失败的给具体的码，
/// 客户端（比如经它 detour 的另一个 scepter）据此换下一个地址；其他的一律"一般失败"。
fn failure_reply(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::NetworkUnreachable => socks5::REPLY_NETWORK_UNREACHABLE,
        io::ErrorKind::HostUnreachable => socks5::REPLY_HOST_UNREACHABLE,
        io::ErrorKind::ConnectionRefused => socks5::REPLY_CONNECTION_REFUSED,
        io::ErrorKind::TimedOut => socks5::REPLY_TTL_EXPIRED,
        _ => socks5::REPLY_GENERAL_FAILURE,
    }
}

async fn reply(stream: &mut TcpStream, rep: u8, bound: &Address) -> io::Result<()> {
    let mut buf = vec![socks5::VERSION, rep, 0];
    socks5::write_addr(&mut buf, bound)?;
    stream.write_all(&buf).await
}

/// CONNECT 的绑定地址客户端基本不用，填 0.0.0.0:0。
fn unspecified() -> Address {
    Address::Ip((Ipv4Addr::UNSPECIFIED, 0).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 发过一个大回包后，拼回包的缓冲缩回来，不一直占着；包照样完整发出去。
    #[tokio::test]
    async fn reply_buffer_shrinks_after_big_packet() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        dial::configure_udp(&socket);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = client.local_addr().unwrap();
        let from = Address::Ip("1.2.3.4:53".parse().unwrap());
        let mut packet = Vec::new();
        let mut buf = vec![0u8; dial::MAX_PACKET];
        let counters = UdpCounters::default();
        for len in [20_000, 100] {
            send_to_client(&socket, &mut packet, to, &from, &vec![7; len], &counters);
            assert!(packet.capacity() <= KEEP_REPLY_CAPACITY, "{len}");
            let (n, _) = client.recv_from(&mut buf).await.unwrap();
            let (got, start) = socks5::decode_udp(&buf[..n]).unwrap();
            assert_eq!((got, n - start), (from.clone(), len));
        }
        assert!(packet.capacity() > 0, "小包不用每次重新分配");
        assert_eq!(counters.client_sent.get(), 2);
        assert_eq!(counters.client_send_failures.get(), 0);

        // 加头后超过 UDP 上限，socket 拒绝；域名过长连包头也编不出来。
        send_to_client(&socket, &mut packet, to, &from, &[7; 65507], &counters);
        assert_eq!(counters.client_send_failures.get(), 1);
        let bad = Address::Domain("x".repeat(256), 53);
        send_to_client(&socket, &mut packet, to, &bad, b"x", &counters);
        assert_eq!(counters.client_send_failures.get(), 2);
        assert_eq!(counters.client_sent.get(), 2);
    }
}
