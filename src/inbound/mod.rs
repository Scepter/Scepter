//! 入站：接收客户端连接，弄清楚"它想去哪"，然后交给 Tunnel。

pub mod direct;
pub mod socks;
pub mod tun;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::config::InboundConfig;
use crate::dial;
#[cfg(desktop)]
use crate::platform;
use crate::tunnel::Tunnel;

/// 接受连接出错后等多久再继续。
const ACCEPT_ERROR_DELAY: Duration = Duration::from_millis(100);

/// 一个监听好的入站，之后一直运行，出错时结束。
pub type Server = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;

/// 按配置监听（打开网卡）。端口被占用、没有权限这类错误在这里返回，而不是等到后台任务里才出错。
/// 返回的 future 在被 spawn 之前不会运行，丢掉它就释放了监听。
/// TUN 入站还返回它对系统的修改（[`platform::Takeover`]），drop 时撤销；开了 `auto-route` 时要传 `network`。
#[cfg(desktop)]
pub async fn bind(
    config: InboundConfig,
    tunnel: Arc<Tunnel>,
    network: Option<&platform::Network>,
) -> anyhow::Result<(Server, Option<platform::Takeover>)> {
    Ok(match config {
        InboundConfig::Tun(config) => {
            let (device, ifaces, takeover) = tun::open(&config, network).await?;
            let server = async move { tun::serve(&config, device, ifaces, tunnel).await };
            (Box::pin(server), Some(takeover))
        }
        config => (bind_listener(config, tunnel).await?, None),
    })
}

/// 托管模式：TUN 入站接过 App 交来的网卡 `tun_fd`，不改系统设置；其他入站照常监听。
/// 配置已由 config::build 按托管模式检查过（正好一个 TUN 入站）。
#[cfg(target_vendor = "apple")]
pub async fn bind_hosted(
    config: InboundConfig,
    tunnel: Arc<Tunnel>,
    tun_fd: std::os::fd::BorrowedFd<'_>,
) -> anyhow::Result<Server> {
    match config {
        InboundConfig::Tun(config) => {
            let (device, ifaces) = tun::adopt(&config, tun_fd).await?;
            Ok(Box::pin(async move {
                tun::serve(&config, device, ifaces, tunnel).await
            }))
        }
        config => bind_listener(config, tunnel).await,
    }
}

/// 监听端口的入站（socks、direct）。
async fn bind_listener(config: InboundConfig, tunnel: Arc<Tunnel>) -> anyhow::Result<Server> {
    Ok(match config {
        InboundConfig::Socks { tag, listen } => {
            let listener = socks::bind(&tag, listen).await?;
            Box::pin(socks::serve(tag.into(), listener, tunnel))
        }
        InboundConfig::Direct { tag, listen } => {
            let listener = direct::bind(&tag, listen).await?;
            Box::pin(direct::serve(tag.into(), listener, tunnel))
        }
        InboundConfig::Tun(config) => anyhow::bail!("入站 {} 不是监听端口的入站", config.tag),
    })
}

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
                dial::configure_tcp(&stream);
                // 每条连接一个任务，互不影响
                let conn = handle(stream, peer);
                conns.spawn(tunnel.track(async move {
                    if let Err(e) = conn.await {
                        tracing::debug!("{peer} 连接结束: {e:#}");
                    }
                    // 连接结束才还名额
                    drop(permit);
                }));
            }
            // 回收已结束的连接任务，否则 JoinSet 会一直攒着它们的结果
            Some(_) = conns.join_next() => {}
        }
    }
}
