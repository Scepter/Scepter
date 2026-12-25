//! 入站：接收客户端连接，弄清楚"它想去哪"，然后交给 Tunnel。

pub mod direct;
pub mod endpoint;
pub mod socks;
pub mod tproxy;
pub mod tun;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;

use crate::config::InboundConfig;
use crate::dial;
#[cfg(desktop)]
use crate::platform;
use crate::route::RejectMethod;
use crate::session::Metadata;
use crate::tunnel::{Shared, Tunnel};
use crate::udp_stats::UdpCounters;

/// 客户端的发送缓冲满了就丢，不阻塞入站收包。
fn send_udp_reply(socket: &UdpSocket, client: SocketAddr, data: &[u8], counters: &UdpCounters) {
    let result = dial::udp_send_now(socket, data, Some(client));
    counters.client_send(result.is_ok());
    if let Err(e) = result {
        tracing::debug!("发回 {client} 失败: {e}");
    }
}

/// 接受连接出错后等多久再继续。
const ACCEPT_ERROR_DELAY: Duration = Duration::from_millis(100);
/// 接受连接一直出错时（比如文件描述符用完了）至少隔多久告警一次。
const ACCEPT_ERROR_WARN: Duration = Duration::from_secs(10);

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

/// 托管模式：TUN 入站的包经 App 的包流（`port`）收发，不改系统设置；其他入站照常监听。
/// 配置已由 build 按托管模式检查过（正好一个 TUN 入站）。
#[cfg(target_vendor = "apple")]
pub async fn bind_hosted(
    config: InboundConfig,
    tunnel: Arc<Tunnel>,
    port: &Arc<crate::platform::TunPort>,
) -> anyhow::Result<Server> {
    match config {
        InboundConfig::Tun(config) => {
            let (device, ifaces) = tun::adopt(&config, port.clone()).await?;
            Ok(Box::pin(async move {
                tun::serve(&config, device, ifaces, tunnel).await
            }))
        }
        config => bind_listener(config, tunnel).await,
    }
}

/// 监听端口的入站（socks、direct、tproxy）。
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
        #[cfg(target_os = "linux")]
        InboundConfig::Tproxy { tag, listen } => {
            let listener = tproxy::bind(&tag, listen).await?;
            Box::pin(tproxy::serve(tag.into(), listener, tunnel))
        }
        #[cfg(not(target_os = "linux"))]
        InboundConfig::Tproxy { tag, .. } => anyhow::bail!("入站 {tag}：tproxy 入站只支持 Linux"),
        InboundConfig::Tun(config) => anyhow::bail!("入站 {} 不是监听端口的入站", config.tag),
    })
}

/// 裸 TCP 入站（direct、TUN）的一条连接：路由、连上对端、转发。被规则拒绝时，`default` 零 linger 关闭，
/// 客户端收到 RST；`drop` 由 [`Tunnel::serve`] 挂到上限再关（docs/design/reject.md 第 4 节）。
async fn relay_tcp(
    tunnel: &Tunnel,
    mut meta: Metadata,
    stream: &mut TcpStream,
) -> anyhow::Result<()> {
    let connected = tunnel.connect(&mut meta).await?;
    if connected.rejected() == Some(RejectMethod::Default)
        && let Err(e) = stream.set_zero_linger()
    {
        // 设不上就是普通关闭，客户端看到 EOF
        tracing::debug!("{} 设置零 linger 失败: {e}", meta.source);
    }
    let served = tunnel.serve(&mut meta, connected, stream).await;
    Ok(reset_if_needed(stream, served).await?)
}

/// [`Tunnel::serve`] 要客户端看到 RST 的（[`crate::tunnel::needs_reset`]：嗅探后才拒绝，docs/design/sniff.md 4.1；
/// 客户端还在等数据时转发被切断）：零 linger 关闭。
///
/// 零 linger 会丢掉发送缓冲里还没送到的，所以先等它们送完：远端可能发完整个回复再 RST，直连时客户端照样收得全。
async fn reset_if_needed(stream: &TcpStream, served: std::io::Result<()>) -> std::io::Result<()> {
    if let Err(e) = &served
        && crate::tunnel::needs_reset(e)
    {
        sent(|| unsent(stream)).await;
        if let Err(e) = stream.set_zero_linger() {
            tracing::debug!("设置零 linger 失败: {e}");
        }
    }
    served
}

/// 最多等 [`SENT_WAIT`]，到 `unsent`（发送缓冲里还有多少字节没送到）是 0。读不出来（None）时只等
/// [`SENT_BLIND`]：本机的客户端一般早就收完了。
async fn sent(unsent: impl Fn() -> Option<usize>) {
    let deadline = tokio::time::Instant::now() + SENT_WAIT;
    loop {
        match unsent() {
            Some(0) => return,
            Some(_) if tokio::time::Instant::now() >= deadline => return,
            Some(_) => tokio::time::sleep(SENT_POLL).await,
            None => return tokio::time::sleep(SENT_BLIND).await,
        }
    }
}

const SENT_WAIT: Duration = Duration::from_secs(10);
const SENT_POLL: Duration = Duration::from_millis(10);
const SENT_BLIND: Duration = Duration::from_millis(500);

/// 发送缓冲里还没被对方确认的字节数。Windows 上没有现成的读法，是 None。
fn unsent(stream: &TcpStream) -> Option<usize> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let mut n: libc::c_int = 0;
        // SAFETY: fd 在 stream 活着时有效，两种调用都只写一个 int
        #[cfg(target_vendor = "apple")]
        let result = unsafe {
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            let value = (&raw mut n).cast();
            libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_NWRITE, value, &mut len)
        };
        // SAFETY: 同上
        #[cfg(not(target_vendor = "apple"))]
        let result = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut n) };
        (result == 0).then_some(usize::try_from(n).unwrap_or(0))
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        None
    }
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
    shared: &Shared,
    handle: F,
) -> anyhow::Result<()>
where
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    // 连接任务归属于这个入站，而不是直接用 tokio::spawn 放出去：
    // 入站任务被取消时 conns 随之 drop，里面的连接也一起中止。Instance::stop 能停干净靠的就是这个。
    let mut conns = JoinSet::new();
    let mut errors = Throttle::new(ACCEPT_ERROR_WARN);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    // 多半是暂时的（比如文件描述符用完了），不能因此让整个入站退出。
                    // 稍等一下再继续，免得错误一直出现时空转；一直出错时不每 100 毫秒告警一次
                    Err(e) => {
                        if let Some(more) = errors.hit(tokio::time::Instant::now()) {
                            tracing::warn!("入站 {tag} 接受连接失败: {e}{}", Throttle::since_last(more));
                        }
                        tokio::time::sleep(ACCEPT_ERROR_DELAY).await;
                        continue;
                    }
                };
                // 满了的时候 tcp_permit 记一次拒绝（限频告警），这里不再逐条记日志
                let Some(permit) = shared.tcp_permit() else {
                    continue;
                };
                dial::configure_tcp(&stream);
                // 每条连接一个任务，互不影响
                let conn = handle(stream, peer);
                conns.spawn(shared.track(async move {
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

/// 同一种问题的限频告警：第一次马上报，之后至少隔 `every` 才再报一次，带上这段时间又出了几次。
/// 不需要后台定时器：汇总在下一次出问题时报，之后不再出就不报。
pub(crate) struct Throttle {
    every: Duration,
    last: Option<tokio::time::Instant>,
    /// 上次报了之后又出了几次。
    more: u64,
}

impl Throttle {
    pub(crate) fn new(every: Duration) -> Self {
        Throttle {
            every,
            last: None,
            more: 0,
        }
    }

    /// 又出了一次。该报了返回 `Some`（上次报了之后又出的次数，不算这次），否则 `None`。
    pub(crate) fn hit(&mut self, now: tokio::time::Instant) -> Option<u64> {
        match self.last {
            Some(at) if now.duration_since(at) < self.every => {
                self.more += 1;
                None
            }
            _ => {
                self.last = Some(now);
                Some(std::mem::take(&mut self.more))
            }
        }
    }

    /// 接在告警后面的"之后又有几次"，没有时是空的。
    pub(crate) fn since_last(more: u64) -> String {
        match more {
            0 => String::new(),
            n => format!("（上次告警后又有 {n} 次）"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_reports_first_then_counts() {
        let start = tokio::time::Instant::now();
        let mut throttle = Throttle::new(Duration::from_secs(10));
        assert_eq!(throttle.hit(start), Some(0));
        for i in 1..100 {
            assert_eq!(throttle.hit(start + Duration::from_millis(100 * i)), None);
        }
        assert_eq!(throttle.hit(start + Duration::from_secs(10)), Some(99));
        assert_eq!(throttle.hit(start + Duration::from_secs(11)), None);
        assert_eq!(throttle.hit(start + Duration::from_secs(30)), Some(1));
        assert_eq!(Throttle::since_last(0), "");
        assert!(Throttle::since_last(3).contains('3'));
    }
}
