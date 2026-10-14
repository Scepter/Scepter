use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::session::Metadata;
use crate::socks5;
use crate::tunnel::Tunnel;

/// 监听端口。和 `serve` 分开，是为了让"端口被占用"这类错误在启动时就返回给调用方，
/// 而不是等到后台任务里才出错。
pub async fn bind(tag: &str, listen: SocketAddr) -> anyhow::Result<TcpListener> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("入站 {tag} 监听 {listen} 失败"))?;
    tracing::info!("入站 {tag} 监听 {listen}");
    Ok(listener)
}

/// socks5 入站（只支持无认证、TCP CONNECT）。
pub async fn serve(tag: String, listener: TcpListener, tunnel: Arc<Tunnel>) -> anyhow::Result<()> {
    // 连接任务归属于这个入站，而不是直接用 tokio::spawn 放出去：
    // 入站任务被取消时 conns 随之 drop，里面的连接也一起中止。Instance::stop 能停干净靠的就是这个。
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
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
    // 1. 握手：VER NMETHODS METHODS...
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

    // 2. 请求：VER CMD RSV + 目标地址
    let mut req = [0u8; 3];
    stream.read_exact(&mut req).await?;
    let dst = socks5::read_addr(&mut stream).await?;
    if req[1] != socks5::CMD_CONNECT {
        // UDP ASSOCIATE(3)、BIND(2) 暂不支持
        reply(&mut stream, socks5::REPLY_COMMAND_NOT_SUPPORTED).await?;
        bail!("不支持的命令 {}", req[1]);
    }

    // 3. 交给 Tunnel：路由、出站、连接。连上之后才回复成功
    let mut meta = Metadata::new(tag, peer, dst);
    let mut remote = match tunnel.connect(&mut meta).await {
        Ok(remote) => remote,
        Err(e) => {
            reply(&mut stream, socks5::REPLY_GENERAL_FAILURE).await?;
            return Err(e.into());
        }
    };
    reply(&mut stream, socks5::REPLY_SUCCEEDED).await?;

    // 4. 双向转发，直到任一边关闭
    tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
    Ok(())
}

/// 回复：VER REP RSV + 绑定地址。CONNECT 的绑定地址客户端基本不用，填 0.0.0.0:0。
async fn reply(stream: &mut TcpStream, rep: u8) -> std::io::Result<()> {
    stream
        .write_all(&[socks5::VERSION, rep, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
}
