//! 命令行外壳：负责日志、读配置文件、处理退出信号。内核逻辑都在 lib.rs 里。
//! 这里不要加内核功能，App 等其他外壳用不到 main.rs。

#[cfg(desktop)]
use tracing_subscriber::EnvFilter;
#[cfg(desktop)]
use tracing_subscriber::layer::SubscriberExt;
#[cfg(desktop)]
use tracing_subscriber::util::SubscriberInitExt;

/// Control API 的日志缓冲：最多这么多条、这么多字节（开了接口才有）。
#[cfg(desktop)]
const LOG_RECORDS: usize = 2048;
#[cfg(desktop)]
const LOG_BYTES: usize = 512 << 10;

/// iOS 这类系统上内核只能当库用（托管模式），命令行外壳没有意义。
#[cfg(not(desktop))]
fn main() {
    eprintln!("这个系统上内核只能由 App 当库调用");
}

#[cfg(desktop)]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config.yaml".into());
    // 状态、缓存放在主配置旁边（docs/design/storage.md 第 2 节）
    let files = scepter::FileSource::at(&path)?;
    // 解析不记日志（出错直接返回），所以放在日志初始化之前：开没开 Control API 决定要不要日志缓冲
    let inputs = files.load(&scepter::Defaults::default())?;

    // 日志级别用环境变量 RUST_LOG 控制，默认 info；看解析细节用 RUST_LOG=scepter=debug。
    // 开了 Control API 时最近的日志另存一份在内存里，给它的日志端点读（级别同样受 RUST_LOG 限制）
    let logs = inputs
        .config()
        .control_api
        .as_ref()
        .map(|_| std::sync::Arc::new(scepter::logs::LogBuffer::new(LOG_RECORDS, LOG_BYTES)));
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer())
        .with(
            logs.clone()
                .map(|buffer| scepter::logs::layer(Some(buffer), |_, _| {})),
        )
        .init();

    let control_api = inputs.config().control_api.clone();
    // 可能要先下载规则集：还没改系统设置，这时来的信号直接结束进程就行
    let prepared = scepter::Prepared::new(inputs).await?;

    // Control API 先监听（地址被占用时和入站一样启动失败），内核启动好了再把这一次运行交给它
    let api = match &control_api {
        Some(api) => Some(scepter::api::Server::bind(api, logs).await?),
        None => None,
    };

    // 改系统路由之前就接管信号：脚本看到「已启动」马上发来的不能把进程直接杀掉
    let mut signals = Signals::new()?;
    let mut instance = scepter::Instance::start(prepared).await?;
    if let Some(api) = &api {
        api.started(instance.control());
    }
    // 入站都监听好、对系统的修改都做完了（脚本等这一行判断启动完成）
    tracing::info!("已启动");

    // 内核出错或收到退出信号，都先停干净再退出：开了 auto-route 时要把路由、DNS 改回来
    let control = instance.control();
    let result = tokio::select! {
        result = instance.wait() => result,
        name = signals.exit(&control) => {
            tracing::info!("收到 {name}，正在停止");
            Ok(())
        }
    };
    // 先让接口知道这次运行结束了（开着的事件流收到 stopped），再停内核，最后断开接口的连接
    if let Some(api) = &api {
        api.stopped();
    }
    instance.stop().await;
    if let Some(api) = api {
        api.shutdown().await;
    }
    result
}

/// 进程的信号：要退出的，和（Unix）要重载的 SIGHUP。
#[cfg(all(desktop, unix))]
struct Signals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
    /// 控制终端。它关掉时系统发的也是 SIGHUP，这时要退出，不是重载。
    /// 启动时 SIGHUP 是忽略的（`nohup`）就不看它：终端关掉也接着跑，那时多重载一次没有坏处。
    terminal: Option<std::fs::File>,
}

#[cfg(all(desktop, unix))]
impl Signals {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        // SAFETY: 只读现在的设置，全零的 sigaction 是合法的值
        let detached = unsafe {
            let mut now: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut now) == 0
                && now.sa_sigaction == libc::SIG_IGN
        };
        Ok(Signals {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
            terminal: if detached { None } else { terminal() },
        })
    }

    /// 等到要退出，返回信号的名字：Ctrl+C，SIGTERM（systemd、kill 的默认信号），终端关掉。
    /// 期间每收到一次 SIGHUP 就重载一次配置，结果由内核记进日志。
    async fn exit(&mut self, control: &scepter::Control) -> &'static str {
        loop {
            tokio::select! {
                _ = self.interrupt.recv() => return "Ctrl+C",
                _ = self.terminate.recv() => return "SIGTERM",
                _ = self.hangup.recv() => {}
            }
            if self.terminal.as_ref().is_some_and(closed) {
                return "终端关闭";
            }
            tracing::info!("收到 SIGHUP，重载配置");
            // 不在这里等：重载可能要下载，期间还要能收别的信号。同时来几次的内核自己排队
            let control = control.clone();
            tokio::spawn(async move { control.reload().await });
        }
    }
}

/// 控制终端。沙箱里可能打不开 `/dev/tty`，这时用标准输入输出里的。
#[cfg(all(desktop, unix))]
fn terminal() -> Option<std::fs::File> {
    use std::io::IsTerminal;
    use std::os::fd::{AsFd, BorrowedFd};
    fn copy(fd: BorrowedFd<'_>) -> Option<std::fs::File> {
        let fd = fd.is_terminal().then(|| fd.try_clone_to_owned().ok())??;
        Some(fd.into())
    }
    let tty = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/tty");
    tty.ok()
        .or_else(|| copy(std::io::stdin().as_fd()))
        .or_else(|| copy(std::io::stdout().as_fd()))
        .or_else(|| copy(std::io::stderr().as_fd()))
}

/// 终端已经断开了。Linux 上 poll 报挂断；macOS 的 poll 不支持 `/dev/tty`，写（零字节）会报 EIO。
#[cfg(all(desktop, unix))]
fn closed(terminal: &std::fs::File) -> bool {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let mut fd = libc::pollfd {
        fd: terminal.as_raw_fd(),
        // macOS 上什么都不等就不报挂断
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: 只有一个，调用期间有效；超时是 0，不等待
    unsafe { libc::poll(&mut fd, 1, 0) };
    let mut terminal = terminal;
    fd.revents & libc::POLLHUP != 0
        || terminal
            .write(&[])
            .is_err_and(|e| e.raw_os_error() == Some(libc::EIO))
}

/// 进程的信号。Windows 没有要求重载的信号，用 Control API。
#[cfg(windows)]
struct Signals {
    interrupt: tokio::signal::windows::CtrlC,
    close: tokio::signal::windows::CtrlClose,
    logoff: tokio::signal::windows::CtrlLogoff,
    shutdown: tokio::signal::windows::CtrlShutdown,
}

#[cfg(windows)]
impl Signals {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::windows::{ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};
        Ok(Signals {
            interrupt: ctrl_c()?,
            close: ctrl_close()?,
            logoff: ctrl_logoff()?,
            shutdown: ctrl_shutdown()?,
        })
    }

    /// 等到要退出，返回原因：Ctrl+C，关闭控制台窗口、注销和关机（系统只等几秒，停不完也比不改回路由好）。
    async fn exit(&mut self, _: &scepter::Control) -> &'static str {
        tokio::select! {
            _ = self.interrupt.recv() => "Ctrl+C",
            _ = self.close.recv() => "关闭窗口",
            _ = self.logoff.recv() => "注销",
            _ = self.shutdown.recv() => "关机",
        }
    }
}
