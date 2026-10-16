//! 入站：接收客户端连接，弄清楚"它想去哪"，然后交给 Tunnel。

pub mod direct;
pub mod socks;
pub mod tun;

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::tunnel::Tunnel;

/// 接受连接出错后等多久再继续。
const ACCEPT_ERROR_DELAY: Duration = Duration::from_millis(100);

/// 监听 TCP 端口。和 `serve_tcp` 分开，是为了让"端口被占用"这类错误在启动时就返回给调用方，
/// 而不是等到后台任务里才出错。
async fn bind_tcp(tag: &str, listen: SocketAddr) -> anyhow::Result<TcpListener> {
    TcpListener::bind(listen)
        .await
        .with_context(|| format!("入站 {tag} 监听 TCP {listen} 失败"))
}

/// 接受连接，每条连接交给 `handle` 在单独的任务里处理。
/// 连接数到了上限（`limits.tcp-connections`）时，新连接接受后马上关闭，不排队。
async fn serve_tcp<F, Fut>(
    tag: &str,
    listener: TcpListener,
    tunnel: &Tunnel,
    handle: F,
) -> anyhow::Result<()>
where
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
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
                let Some(permit) = tunnel.tcp_permit() else {
                    tracing::warn!("TCP 连接太多，入站 {tag} 关闭 {peer} 的连接");
                    continue;
                };
                // 每条连接一个任务，互不影响
                let conn = handle(stream, peer);
                conns.spawn(async move {
                    if let Err(e) = conn.await {
                        tracing::debug!("{peer} 连接结束: {e:#}");
                    }
                    // 连接结束才还名额
                    drop(permit);
                });
            }
            // 回收已结束的连接任务，否则 JoinSet 会一直攒着它们的结果
            Some(_) = conns.join_next() => {}
        }
    }
}
