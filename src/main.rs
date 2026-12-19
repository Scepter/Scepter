//! 命令行外壳：负责日志、读配置文件、处理退出信号。内核逻辑都在 lib.rs 里。
//! 这里不要加内核功能，App 等其他外壳用不到 main.rs。

#[cfg(desktop)]
use anyhow::Context;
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
    let text = std::fs::read_to_string(&path).with_context(|| format!("读取配置 {path} 失败"))?;
    // 规则集的 path 相对主配置所在的目录（docs/design/rule-set.md 第 6 节）
    let dir = std::path::Path::new(&path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    // 远程规则集的缓存放在主配置旁边（docs/design/rule-set.md 7.4）
    let defaults = scepter::Defaults::default()
        .with_resource_dir(dir)
        .with_cache_dir(dir.join(".scepter-cache"));
    // 解析不记日志（出错直接返回），所以放在日志初始化之前：开没开 Control API 决定要不要日志缓冲
    let config = scepter::Config::parse_with(&text, &defaults)?;

    // 日志级别用环境变量 RUST_LOG 控制，默认 info；看解析细节用 RUST_LOG=scepter=debug。
    // 开了 Control API 时最近的日志另存一份在内存里，给它的日志端点读（级别同样受 RUST_LOG 限制）
    let logs = config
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

    // 远程规则集：先下载还没有的（启动本身不联网，docs/design/rule-set.md 7.5）
    let report = config
        .update_resources(scepter::UpdateRequest {
            selections: &scepter::Selections::new(),
            tags: None,
            all: false,
            hosted: false,
            // 下面 Prepared::new 就要检查
            verify: false,
            cancel: Default::default(),
        })
        .await?;
    if !report.ready {
        let failed: Vec<String> = report
            .items
            .iter()
            .filter_map(|i| i.error.as_ref().map(|e| format!("规则集 {}：{e}", i.tag)))
            .chain(report.check_error.clone())
            .collect();
        anyhow::bail!("远程规则集没准备好：{}", failed.join("；"));
    }

    // Control API 先监听（地址被占用时和入站一样启动失败），内核启动好了再把这一次运行交给它
    let api = match &config.control_api {
        Some(api) => Some(scepter::api::Server::bind(api, logs).await?),
        None => None,
    };

    let mut instance = scepter::Instance::start(scepter::Prepared::new(config)?).await?;
    if let Some(api) = &api {
        api.started(instance.control());
    }
    // 入站都监听好、对系统的修改都做完了（脚本等这一行判断启动完成）
    tracing::info!("已启动");

    // 内核出错或收到退出信号，都先停干净再退出：开了 auto-route 时要把路由、DNS 改回来
    let result = tokio::select! {
        result = instance.wait() => result,
        signal = exit_signal() => signal.map(|name| tracing::info!("收到 {name}，正在停止")),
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

/// 等退出信号，返回信号的名字：Ctrl+C，Unix 上还有 SIGTERM（systemd、kill 的默认信号），
/// Windows 上还有关闭控制台窗口、注销和关机（系统只等几秒，停不完也比不改回路由好）。
#[cfg(desktop)]
async fn exit_signal() -> anyhow::Result<&'static str> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r.map(|()| "Ctrl+C"),
            _ = term.recv() => Ok("SIGTERM"),
        }
        .map_err(Into::into)
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_close, ctrl_logoff, ctrl_shutdown};
        let (mut close, mut logoff, mut shutdown) =
            (ctrl_close()?, ctrl_logoff()?, ctrl_shutdown()?);
        tokio::select! {
            r = tokio::signal::ctrl_c() => r.map(|()| "Ctrl+C").map_err(Into::into),
            _ = close.recv() => Ok("关闭窗口"),
            _ = logoff.recv() => Ok("注销"),
            _ = shutdown.recv() => Ok("关机"),
        }
    }
}
