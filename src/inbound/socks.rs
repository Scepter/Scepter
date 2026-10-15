use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::dial;
use crate::protocol::socks5;
use crate::session::{Address, Metadata, Network};
use crate::tunnel::{Tunnel, UDP_IDLE_TIMEOUT};

/// 从连上来到读出目标地址，最多等多久。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 接受连接出错后等多久再继续。
const ACCEPT_ERROR_DELAY: Duration = Duration::from_millis(100);
/// UDP 包最大 65535 字节，收包缓冲按这个准备。
const MAX_PACKET: usize = 65535;

/// 客户端的请求。
enum Request {
    Connect(Address),
    /// UDP ASSOCIATE。请求里的地址是客户端打算从哪发包，常常填 0.0.0.0:0（不知道时 RFC 要求这样填），
    /// 而且客户端在 NAT 后面时端口会变，所以用不上，不保留。
    UdpAssociate,
}

/// 监听端口。和 `serve` 分开，是为了让"端口被占用"这类错误在启动时就返回给调用方，
/// 而不是等到后台任务里才出错。
pub async fn bind(tag: &str, listen: SocketAddr) -> anyhow::Result<TcpListener> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("入站 {tag} 监听 {listen} 失败"))?;
    tracing::info!("入站 {tag} 监听 {listen}");
    Ok(listener)
}

/// socks5 入站（只支持无认证；CONNECT 和 UDP ASSOCIATE）。
pub async fn serve(tag: String, listener: TcpListener, tunnel: Arc<Tunnel>) -> anyhow::Result<()> {
    // 连接任务归属于这个入站，而不是直接用 tokio::spawn 放出去：
    // 入站任务被取消时 conns 随之 drop，里面的连接也一起中止。Instance::stop 能停干净靠的就是这个。
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    // 多半是暂时的（比如文件描述符用完了），不能因此让整个入站退出。
                    // 稍等一下再继续，免得错误一直出现时空转
                    Err(e) => {
                        tracing::warn!("入站 {tag} 接受连接失败: {e}");
                        tokio::time::sleep(ACCEPT_ERROR_DELAY).await;
                        continue;
                    }
                };
                let tag = tag.clone();
                let tunnel = tunnel.clone();
                // 每条连接一个任务，互不影响
                conns.spawn(async move {
                    if let Err(e) = handle(stream, peer, tag, tunnel).await {
                        tracing::debug!("{peer} 连接结束: {e:#}");
                    }
                });
            }
            // 回收已结束的连接任务，否则 JoinSet 会一直攒着它们的结果
            Some(_) = conns.join_next() => {}
        }
    }
}

async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: String,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    // 握手阶段要有时间限制：否则客户端连上来一个字节都不发，就能一直占着这个连接
    let request = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut stream))
        .await
        .context("握手超时")??;
    let dst = match request {
        Request::Connect(dst) => dst,
        Request::UdpAssociate => return associate(stream, peer, tag, tunnel).await,
    };

    // 3. 交给 Tunnel：路由、出站、连接。连上之后才回复成功
    let mut meta = Metadata::new(tag, Network::Tcp, peer, dst);
    let target = match tunnel.connect(&mut meta).await {
        Ok(target) => target,
        Err(e) => {
            reply(&mut stream, socks5::REPLY_GENERAL_FAILURE, &unspecified()).await?;
            return Err(e.into());
        }
    };
    reply(&mut stream, socks5::REPLY_SUCCEEDED, &unspecified()).await?;

    // 4. 之后的转发由 Tunnel 负责
    tunnel.serve(&meta, target, &mut stream).await?;
    Ok(())
}

/// UDP ASSOCIATE：给这个客户端开一个 UDP 端口，在上面收发带 socks5 包头的 UDP 包。
/// TCP 控制连接一断，这个关联和它的所有 flow 就结束（RFC 1928 第 7 节）。
/// 客户端 [`UDP_IDLE_TIMEOUT`] 没发 UDP 包（包括一直不发第一个包，这一点和 sing-box 一样）也结束：
/// 这时它的映射都已经过期了，留着关联只是白占端口。只算客户端发的包，原因见 [`UDP_IDLE_TIMEOUT`]。
async fn associate(
    mut control: TcpStream,
    peer: SocketAddr,
    tag: String,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    // 绑在控制连接的本地 IP 上（和 sing-box 一样）：入站监听 0.0.0.0 时，
    // 回复给客户端的必须是一个它连得上的具体地址
    let local = control.local_addr()?;
    let socket = match UdpSocket::bind((local.ip(), 0)).await {
        Ok(socket) => socket,
        Err(e) => {
            reply(&mut control, socks5::REPLY_GENERAL_FAILURE, &unspecified()).await?;
            return Err(e).context("开 UDP 端口失败");
        }
    };
    let bound = socket.local_addr()?;
    reply(
        &mut control,
        socks5::REPLY_SUCCEEDED,
        &Address::from_ip(bound.ip(), bound.port()),
    )
    .await?;
    tracing::debug!("{peer} 的 UDP 关联在 {bound}");

    let client_ip = peer.ip().to_canonical();
    let mut session = tunnel.udp_session(tag);
    let mut buf = vec![0u8; MAX_PACKET];
    let mut control_buf = [0u8; 64];
    let idle = tokio::time::sleep(UDP_IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            () = &mut idle => bail!("UDP 关联空闲超时"),
            // 控制连接上不该再有数据，有也丢掉；读到结束或出错就结束关联
            read = control.read(&mut control_buf) => match read {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            },
            received = socket.recv_from(&mut buf) => {
                let (n, source) = match received {
                    Ok(received) => received,
                    // Windows 上，发给客户端的包收到"端口不可达"后会报这个错，socket 还能用
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e.into()),
                };
                // 只收这个客户端的包，否则谁都能借这个端口往外发。端口不校验，原因见 Request
                if source.ip().to_canonical() != client_ip {
                    tracing::debug!("丢掉 {source} 发来的包：不是 {peer}");
                    continue;
                }
                match socks5::decode_udp(&buf[..n]).await {
                    Ok((dst, start)) => {
                        session.submit(source, dst, buf[start..n].to_vec());
                        idle.as_mut().reset(Instant::now() + UDP_IDLE_TIMEOUT);
                    }
                    Err(e) => tracing::debug!("丢掉 {source} 发来的坏包: {e}"),
                }
            }
            reply = session.recv() => {
                let packet = socks5::encode_udp(&reply.from, &reply.data)?;
                // 不等 socket 可写：发送缓冲满了就丢，免得在这里卡住、处理不了控制连接和客户端的包
                if let Err(e) = dial::udp_send_now(&socket, &packet, Some(reply.client)) {
                    tracing::debug!("发回 {} 失败: {e}", reply.client);
                }
            }
        }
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
    match req[1] {
        socks5::CMD_CONNECT => Ok(Request::Connect(socks5::read_addr(stream).await?)),
        socks5::CMD_UDP_ASSOCIATE => {
            socks5::read_addr(stream).await?;
            Ok(Request::UdpAssociate)
        }
        // BIND(2) 暂不支持
        cmd => {
            reply(stream, socks5::REPLY_COMMAND_NOT_SUPPORTED, &unspecified()).await?;
            bail!("不支持的命令 {cmd}");
        }
    }
}

/// 回复：VER REP RSV + 绑定地址。
async fn reply(stream: &mut TcpStream, rep: u8, bound: &Address) -> io::Result<()> {
    let mut buf = vec![socks5::VERSION, rep, 0];
    socks5::write_addr(&mut buf, bound)?;
    stream.write_all(&buf).await
}

/// CONNECT 的绑定地址客户端基本不用，填 0.0.0.0:0。
fn unspecified() -> Address {
    Address::Ip((Ipv4Addr::UNSPECIFIED, 0).into())
}
