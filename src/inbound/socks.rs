use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::session::Metadata;
use crate::socks5;
use crate::tunnel::Tunnel;

/// socks5 入站（只支持无认证、TCP CONNECT）。
pub async fn serve(tag: String, listen: SocketAddr, tunnel: Arc<Tunnel>) -> anyhow::Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("入站 {tag} 监听 {listen} 失败"))?;
    tracing::info!("入站 {tag} 监听 {listen}");

    loop {
        let (stream, peer) = listener.accept().await?;
        let tag = tag.clone();
        let tunnel = tunnel.clone();
        // 每条连接一个任务，互不影响
        tokio::spawn(async move {
            if let Err(e) = handle(stream, peer, tag, tunnel).await {
                tracing::debug!("{peer} 连接结束: {e:#}");
            }
        });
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
