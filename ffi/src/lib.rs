//! scepter 内核的 C 接口，给 iOS / macOS 的 Network Extension 用。接口说明和约定见 `include/scepter.h`。
//!
//! 内核本身不初始化日志、不建运行时（见 scepter 的 lib.rs），这两件事在这一层做：
//! - 日志：全局装一个 tracing subscriber，每条日志格式化好后放进进程里的日志缓冲（[`scepter_logs`] 读），
//!   不低于 App 要求的级别的再交给 App 设置的回调。
//! - 运行时：每个实例一个 tokio 多线程运行时（2 个工作线程，NE 的内存很紧），停止时一起销毁。

use std::cell::Cell;
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};

use anyhow::{Context, anyhow};
use ipnet::IpNet;
use scepter::logs::{LogBuffer, LogLevel};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{EnvFilter, Registry, reload};

pub type LogFn = extern "C" fn(ctx: *mut c_void, level: i32, msg: *const c_char);

// ---------- 日志 ----------

/// 进程里最近的日志（docs/design/connections.md 第 5 节）：2048 条、256 KiB，NE 的内存很紧。
static LOGS: LazyLock<Arc<LogBuffer>> = LazyLock::new(|| Arc::new(LogBuffer::new(2048, 256 << 10)));
/// [`scepter_logs`] 一次最多返回的消息字节数（JSON 转义之前），一页能放进一次 IPC 回复。
const LOG_PAGE_BYTES: usize = 64 << 10;

/// App 设置的日志回调。`ctx` 存成整数：裸指针不是 Send / Sync，指向什么、能不能跨线程用由 App 保证。
#[derive(Clone, Copy)]
struct Sink {
    log: LogFn,
    ctx: usize,
    /// 只把不低于这个级别的交给回调（[`level_code`] 的数，越小越严重）。
    level: i32,
}

/// 读锁在回调期间一直拿着：[`scepter_set_logger`] 替换回调时拿写锁，等正在进行的回调都结束才返回，
/// 所以它返回后旧的 `ctx` 不会再被用到。
static SINK: RwLock<Option<Sink>> = RwLock::new(None);
/// 全局 subscriber 只能装一次，之后只换过滤规则。装上了才有日志缓冲。
static FILTER: OnceLock<reload::Handle<EnvFilter, Registry>> = OnceLock::new();
/// [`scepter_set_logger`] 整个过程串行：换回调和换过滤规则要一起生效。
static SET_LOGGER: Mutex<()> = Mutex::new(());

thread_local! {
    /// 这个线程正在执行日志回调。回调里再产生的日志（比如回调调用了会报错的 FFI 函数）不再交给回调：
    /// 再去拿 SINK 的读锁，碰上排队等写锁的 set_logger 就会死锁。
    static IN_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

/// 头文件里 `SCEPTER_LOG_*` 的数。
fn level_code(level: LogLevel) -> i32 {
    match level {
        LogLevel::Error => 1,
        LogLevel::Warn => 2,
        LogLevel::Info => 3,
        LogLevel::Debug => 4,
        LogLevel::Trace => 5,
    }
}

/// 把一条日志交给 App 的回调（够级别的话）。
fn forward(level: LogLevel, message: &str) {
    if IN_CALLBACK.get() {
        return;
    }
    let Ok(sink) = SINK.read() else { return };
    let Some(sink) = *sink else { return };
    let level = level_code(level);
    if level > sink.level {
        return;
    }
    let msg = to_cstring(message.as_bytes().to_vec());
    IN_CALLBACK.set(true);
    (sink.log)(sink.ctx as *mut c_void, level, msg.as_ptr());
    IN_CALLBACK.set(false);
}

fn parse_filter(filter: Option<&str>) -> EnvFilter {
    let text = filter.unwrap_or("info");
    EnvFilter::try_new(text).unwrap_or_else(|e| {
        // 这时还没有可用的日志，只能写 stderr；NE 里会进系统日志
        eprintln!("日志过滤规则 `{text}` 写错了（{e}），改用 info");
        EnvFilter::new("info")
    })
}

/// 第一次调用时装上全局 subscriber，以后只换过滤规则。
fn install_logger(filter: EnvFilter) {
    if let Some(handle) = FILTER.get() {
        let _ = handle.reload(filter);
        return;
    }
    let (filter, handle) = reload::Layer::new(filter);
    // 只装 tracing 的 subscriber，不接管 `log`（try_init 会顺带装 LogTracer，宿主已经有 log 的 logger 时，
    // 它在 subscriber 装好之后才失败，过滤规则就再也换不了）。别的代码已经装过 subscriber 时装不上，只能用别人的
    let subscriber = tracing_subscriber::registry()
        .with(filter)
        .with(scepter::logs::layer(Some(LOGS.clone()), forward));
    if tracing::subscriber::set_global_default(subscriber).is_ok() {
        let _ = FILTER.set(handle);
        // panic 的信息也进日志，否则在 NE 里只能去翻系统日志
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            tracing::error!("内核 panic: {info}");
            default(info);
        }));
    }
}

/// # Safety
/// `ctx` 由调用方保证在回调期间可用；`filter` 为 NULL 或指向 NUL 结尾的字符串。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_set_logger(
    log: Option<LogFn>,
    ctx: *mut c_void,
    filter: *const c_char,
    callback_level: i32,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: 调用方保证
        let filter = unsafe { opt_str(filter) }.ok().flatten();
        let filter = parse_filter(filter);
        let _serial = SET_LOGGER.lock().unwrap_or_else(|e| e.into_inner());
        *SINK.write().unwrap_or_else(|e| e.into_inner()) = log.map(|log| Sink {
            log,
            ctx: ctx as usize,
            level: callback_level,
        });
        install_logger(filter);
    }));
}

/// 进程里最近的日志，`since` 之后的最多 `limit` 条，JSON（[`scepter::logs::LogPage`]），见 include/scepter.h。
///
/// # Safety
/// `err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_logs(
    since: u64,
    limit: u32,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        if FILTER.get().is_none() {
            anyhow::bail!(
                "日志缓冲没有装上（还没调用过 scepter_set_logger，或者进程里已经有别的 tracing subscriber）"
            );
        }
        let page = LOGS.read(since, limit as usize, LOG_PAGE_BYTES);
        Ok(to_cstring(serde_json::to_vec(&page)?).into_raw())
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

// ---------- 配置 ----------

/// Apple 的 NE 里的默认值：utun 超过 4064（4096 减 utun 的 32 字节头部空间）会变慢
/// （iOS 上实测，macOS 上待验证）。`memory_limited` 时用内存受限环境的 limits（iOS 的 NE 约 50 MB）。
fn ne_defaults(memory_limited: bool) -> scepter::Defaults {
    let defaults = scepter::Defaults::default().with_tun_mtu(4064);
    if memory_limited {
        defaults.with_constrained_limits()
    } else {
        defaults
    }
}

/// 这个宿主上配置里没写的项用什么值。平台差异只在这里选（docs/design/platform.md「宿主接口」）：
/// macOS 的 NE 没有 iOS 那样的内存上限，先用普通的 limits。
fn parse_config(text: &str) -> anyhow::Result<scepter::Config> {
    scepter::Config::parse_with(text, &ne_defaults(cfg!(target_os = "ios")))
}

/// 同 [`parse_config`]，再带上资源目录（规则集的 `path` 相对它，docs/design/rule-set.md 第 6 节）和
/// 缓存目录（`url` 的名单下载到这里，7.4 节），NULL 时没有。
fn parse_config_in(
    text: &str,
    resource_dir: Option<&str>,
    cache_dir: Option<&str>,
) -> anyhow::Result<scepter::Config> {
    let mut defaults = ne_defaults(cfg!(target_os = "ios"));
    if let Some(dir) = resource_dir {
        defaults = defaults.with_resource_dir(dir);
    }
    if let Some(dir) = cache_dir {
        defaults = defaults.with_cache_dir(dir);
    }
    scepter::Config::parse_with(text, &defaults)
}

/// 宿主保存的分组选择，启动和离线预览共用。坏了当作没有（docs/design/groups.md 第 7 节），不让内核起不来。
fn parse_selections(text: Option<&str>) -> scepter::Selections {
    let Some(text) = text else {
        return scepter::Selections::new();
    };
    serde_json::from_str(text).unwrap_or_else(|e| {
        tracing::warn!("保存的分组选择格式不对，忽略: {e}");
        scepter::Selections::new()
    })
}

/// 宿主保存的出站模式，启动和离线预览共用。NULL 是没保存过；认不出来当作没有（同分组选择），用配置的。
fn parse_mode(text: Option<&str>) -> Option<scepter::Mode> {
    text?
        .parse()
        .inspect_err(|e| tracing::warn!("保存的出站模式不对，用配置的: {e}"))
        .ok()
}

// ---------- 离线预览 ----------

/// 不需要实例：从配置和保存的选择算出各分组启动时的状态，见 include/scepter.h 和
/// [`scepter::Config::preview_groups`]。App 在隧道没运行时调用（docs/design/groups.md 7.1）。
///
/// # Safety
/// `config` 指向 NUL 结尾的字符串；`selections` 为 NULL 或指向 NUL 结尾的字符串；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_config_groups(
    config: *const c_char,
    selections: *const c_char,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let text = unsafe { opt_str(config) }?.context("config 是 NULL")?;
        let config = parse_config(text)?;
        // SAFETY: 调用方保证
        let selections = parse_selections(unsafe { opt_str(selections) }?);
        let json = serde_json::to_vec(&config.preview_groups(&selections)?)?;
        Ok(to_cstring(json).into_raw())
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

/// 不需要实例：启动时的出站模式和它的两个目标，见 include/scepter.h 和 [`scepter::Config::preview_mode`]。
///
/// # Safety
/// `config` 指向 NUL 结尾的字符串；`mode` 为 NULL 或指向 NUL 结尾的字符串；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_config_mode(
    config: *const c_char,
    mode: *const c_char,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let text = unsafe { opt_str(config) }?.context("config 是 NULL")?;
        // SAFETY: 调用方保证
        let mode = parse_mode(unsafe { opt_str(mode) }?);
        let json = serde_json::to_vec(&parse_config(text)?.preview_mode(mode)?)?;
        Ok(to_cstring(json).into_raw())
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

// ---------- 准备 ----------

/// 准备好的实例（[`scepter_prepare`]）：设置网卡时读 [`scepter_prepared_settings`]，设置好了交给
/// `scepter_start` 取走。只能启动一次；句柄本身用 [`scepter_prepared_free`] 释放。
pub struct Prepared {
    /// 被 `scepter_start` 取走后是 None（不管启动成没成功）。
    inner: Mutex<Option<scepter::HostedPrepared>>,
    /// 网卡设置的 JSON，准备时算好：取走之后也能读。
    settings: CString,
}

/// # Safety
/// `config` 指向 NUL 结尾的字符串；`resource_dir`、`cache_dir`、`selections`、`mode` 为 NULL 或指向 NUL 结尾的字符串；
/// `cancel` 为 NULL 或 [`scepter_cancel_new`] 返回的、调用期间不释放的句柄；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_prepare(
    config: *const c_char,
    resource_dir: *const c_char,
    cache_dir: *const c_char,
    selections: *const c_char,
    mode: *const c_char,
    cancel: *const Cancel,
    err: *mut *mut c_char,
) -> *mut Prepared {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let text = unsafe { opt_str(config) }?.context("config 是 NULL")?;
        // SAFETY: 调用方保证
        let config = parse_config_in(text, unsafe { opt_str(resource_dir) }?, unsafe {
            opt_str(cache_dir)
        }?)?;
        // SAFETY: 调用方保证
        let selections = parse_selections(unsafe { opt_str(selections) }?);
        // SAFETY: 调用方保证
        let mode = parse_mode(unsafe { opt_str(mode) }?);
        // SAFETY: 调用方保证
        let cancel = unsafe { cancel.as_ref() }
            .map(|c| c.0.clone())
            .unwrap_or_default();
        let prepared = scepter::HostedPrepared::new(config, &selections, mode, &cancel)?;
        let settings = to_cstring(settings_json(prepared.settings()).into_bytes());
        Ok(Box::into_raw(Box::new(Prepared {
            inner: Mutex::new(Some(prepared)),
            settings,
        })))
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

/// 网卡设置的 JSON（格式见 include/scepter.h）。
fn settings_json(tun: &scepter::HostedTun) -> String {
    let nets = |nets: &[IpNet], v6: bool| -> Vec<serde_json::Value> {
        nets.iter()
            .filter(|n| n.addr().is_ipv6() == v6)
            .map(|n| serde_json::json!({ "address": n.addr().to_string(), "prefix": n.prefix_len() }))
            .collect()
    };
    // 每种 IP 一个对象，网卡没有这种 IP 的地址时是 null
    let family = |v6: bool| -> serde_json::Value {
        let Some(address) = tun.address.iter().find(|n| n.addr().is_ipv6() == v6) else {
            return serde_json::Value::Null;
        };
        serde_json::json!({
            "address": address.addr().to_string(),
            "prefix": address.prefix_len(),
            "routes": nets(&tun.routes, v6),
            "exclude": nets(&tun.route_exclude, v6),
        })
    };
    serde_json::json!({
        "ipv4": family(false),
        "ipv6": family(true),
        "mtu": tun.mtu,
        "dns": tun.dns.iter().map(ToString::to_string).collect::<Vec<_>>(),
    })
    .to_string()
}

/// 网卡设置，见 include/scepter.h。返回的字符串用 `scepter_string_free` 释放。
///
/// # Safety
/// `prepared` 是 [`scepter_prepare`] 返回的、还没释放的句柄。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_prepared_settings(prepared: *const Prepared) -> *mut c_char {
    // SAFETY: 调用方保证
    match unsafe { prepared.as_ref() } {
        Some(p) => p.settings.clone().into_raw(),
        None => ptr::null_mut(),
    }
}

/// 释放准备好的实例（启动过的只剩外壳）。NULL 时什么都不做。不需要 tokio 运行时。
///
/// # Safety
/// `prepared` 为 NULL 或 [`scepter_prepare`] 返回的、还没释放的句柄，释放时没有别的调用在用它。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_prepared_free(prepared: *mut Prepared) {
    if !prepared.is_null() {
        // SAFETY: 调用方保证
        drop(unsafe { Box::from_raw(prepared) });
    }
}

/// 取消句柄（[`scepter_cancel_new`]），给 [`scepter_update_resources`] 和 [`scepter_prepare`] 用：
/// 宿主在开始前建好，要取消时触发。触发在开始之前也算数。
pub struct Cancel(tokio_util::sync::CancellationToken);

/// 建一个取消句柄，用 [`scepter_cancel_free`] 释放。
#[unsafe(no_mangle)]
pub extern "C" fn scepter_cancel_new() -> *mut Cancel {
    Box::into_raw(Box::new(Cancel(tokio_util::sync::CancellationToken::new())))
}

/// 触发：正在用它的准备尽快返回错误，之后再用它的一开始就返回错误。可以在任何线程上调用，可以重复调用。
///
/// # Safety
/// `cancel` 是 [`scepter_cancel_new`] 返回的、还没释放的句柄，或者 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_cancel_fire(cancel: *const Cancel) {
    // SAFETY: 调用方保证
    if let Some(cancel) = unsafe { cancel.as_ref() } {
        cancel.0.cancel();
    }
}

/// 释放取消句柄。
///
/// # Safety
/// `cancel` 是 [`scepter_cancel_new`] 返回的、还没释放的句柄，或者 NULL；释放时不能还有调用在用它。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_cancel_free(cancel: *mut Cancel) {
    if !cancel.is_null() {
        // SAFETY: 调用方保证
        drop(unsafe { Box::from_raw(cancel) });
    }
}

// ---------- 远程规则集（docs/design/rule-set.md 7.5） ----------

/// 远程规则集的状态（磁盘上的版本），JSON 数组，格式见 `include/scepter.h`。不联网，不需要实例。
///
/// # Safety
/// `config` 指向 NUL 结尾的字符串；`resource_dir`、`cache_dir` 为 NULL 或指向 NUL 结尾的字符串；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_resources(
    config: *const c_char,
    resource_dir: *const c_char,
    cache_dir: *const c_char,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let text = unsafe { opt_str(config) }?.context("config 是 NULL")?;
        // SAFETY: 调用方保证
        let config = parse_config_in(text, unsafe { opt_str(resource_dir) }?, unsafe {
            opt_str(cache_dir)
        }?)?;
        let json = serde_json::to_string(&config.resource_status()?)?;
        Ok(to_cstring(json.into_bytes()).into_raw())
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

/// 更新远程规则集：下载、只写成候选版本，下次启动换上。会阻塞（联网），在普通线程上调用。不需要实例，不开隧道也行。
/// 返回 JSON 报告，格式见 `include/scepter.h`。
///
/// # Safety
/// `config` 指向 NUL 结尾的字符串；`resource_dir`、`cache_dir`、`selections`、`tags` 为 NULL 或指向 NUL 结尾的字符串；
/// `cancel` 为 NULL 或 [`scepter_cancel_new`] 返回的、调用期间不会释放的句柄；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn scepter_update_resources(
    config: *const c_char,
    resource_dir: *const c_char,
    cache_dir: *const c_char,
    selections: *const c_char,
    tags: *const c_char,
    all: i32,
    cancel: *const Cancel,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let text = unsafe { opt_str(config) }?.context("config 是 NULL")?;
        // SAFETY: 调用方保证
        let config = parse_config_in(text, unsafe { opt_str(resource_dir) }?, unsafe {
            opt_str(cache_dir)
        }?)?;
        // SAFETY: 调用方保证
        let selections = parse_selections(unsafe { opt_str(selections) }?);
        // SAFETY: 调用方保证
        let tags: Option<Vec<String>> = match unsafe { opt_str(tags) }? {
            Some(t) => Some(serde_json::from_str(t).context("tags 要是 JSON 字符串数组")?),
            None => None,
        };
        // SAFETY: 调用方保证
        let cancel = unsafe { cancel.as_ref() }
            .map(|c| c.0.clone())
            .unwrap_or_default();
        let report = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("创建 tokio 运行时失败")?
            .block_on(config.update_resources(scepter::UpdateRequest {
                selections: &selections,
                tags: tags.as_deref(),
                all: all != 0,
                hosted: true,
                verify: true,
                cancel,
            }))?;
        Ok(to_cstring(serde_json::to_string(&report)?.into_bytes()).into_raw())
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

// ---------- utun ----------

/// # Safety
/// `err` 为 NULL 或可写。
#[cfg(target_vendor = "apple")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_find_utun(err: *mut *mut c_char) -> i32 {
    let result = guard(|| scepter::find_utun().context("查找 utun 网卡失败"));
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(-1)
}

// ---------- 实例 ----------

/// 内核实例。托管模式只支持 Apple 系统（见 `Instance::start_hosted`）。
#[cfg(target_vendor = "apple")]
mod instance {
    use std::sync::mpsc;
    use std::time::Duration;

    use tokio::runtime::Runtime;
    use tokio::sync::oneshot;

    use super::*;

    /// 停止时等运行时里剩下的任务（比如阻塞的 DNS 解析）多久。内核的任务在这之前已经全部结束。
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

    pub type ExitFn = extern "C" fn(ctx: *mut c_void, msg: *const c_char);
    pub type ProbeFn = extern "C" fn(ctx: *mut c_void, ok: i32);

    /// App 拿到的句柄。
    pub struct Instance {
        runtime: Runtime,
        /// 查看、切换分组。内核本身被移进了等待它结束的任务里。
        control: scepter::Control,
        /// 发送（或者 drop）就让内核停下。
        stop: oneshot::Sender<()>,
        /// 内核停干净后收到。
        done: mpsc::Receiver<()>,
    }

    /// 内核自己停下时通知 App。
    struct Exit {
        on_exit: Option<ExitFn>,
        ctx: usize,
    }

    impl Exit {
        fn call(&self, msg: &str) {
            if let Some(on_exit) = self.on_exit {
                let msg = to_cstring(msg.as_bytes().to_vec());
                on_exit(self.ctx as *mut c_void, msg.as_ptr());
            }
        }
    }

    /// # Safety
    /// `prepared` 是 [`scepter_prepare`](super::scepter_prepare) 返回的、还没释放的句柄；
    /// `tun_fd` 是打开的 fd，调用期间有效；`err` 为 NULL 或可写；
    /// `exit_ctx` 由调用方保证在 `on_exit` 调用期间可用。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_start(
        prepared: *mut super::Prepared,
        tun_fd: i32,
        on_exit: Option<ExitFn>,
        exit_ctx: *mut c_void,
        err: *mut *mut c_char,
    ) -> *mut Instance {
        let exit = Exit {
            on_exit,
            ctx: exit_ctx as usize,
        };
        let result = guard(|| {
            // SAFETY: 调用方保证
            let prepared = unsafe { prepared.as_ref() }.context("prepared 是 NULL")?;
            // 不管下面成不成功，都不能再用它启动
            let prepared = prepared
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .context("这份准备好的实例已经启动过")?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("scepter")
                .enable_all()
                .build()
                .context("创建 tokio 运行时失败")?;
            if tun_fd < 0 {
                anyhow::bail!("tun_fd {tun_fd} 无效");
            }
            // SAFETY: 调用方保证 fd 在调用期间打开；内核只在启动时复制它
            let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(tun_fd) };
            let instance = runtime.block_on(scepter::Instance::start_hosted(prepared, fd))?;
            let control = instance.control();
            let (stop, mut stopped) = oneshot::channel();
            let (done_tx, done) = mpsc::channel();
            runtime.spawn(async move {
                let mut instance = instance;
                // None：App 要求停止。两边同时就绪时算 App 要求的
                let failed = tokio::select! {
                    biased;
                    _ = &mut stopped => None,
                    result = instance.wait() => Some(result),
                };
                instance.stop().await;
                // 停的过程中 App 也要求停止了（收到了，或者句柄已经释放），就不再通知
                let requested =
                    !matches!(stopped.try_recv(), Err(oneshot::error::TryRecvError::Empty));
                if let Some(result) = failed.filter(|_| !requested) {
                    let msg = match result {
                        Err(e) => format!("{e:#}"),
                        Ok(()) => "所有入站都结束了".to_string(),
                    };
                    tracing::error!("内核出错停止: {msg}");
                    exit.call(&msg);
                }
                let _ = done_tx.send(());
            });
            Ok(Box::into_raw(Box::new(Instance {
                runtime,
                control,
                stop,
                done,
            })))
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
    }

    /// 所有分组的状态，JSON 数组。只读内存，不等网络。格式和顺序见 `include/scepter.h`。
    ///
    /// # Safety
    /// `instance` 是 [`scepter_start`] 返回的、还没 stop 过的句柄。同一个句柄上的这些函数（`scepter_groups`、
    /// `scepter_select`、`scepter_probe`、`scepter_connections`……）和 `scepter_stop` 由调用方串行，
    /// `scepter_stop` 之后句柄失效。
    /// `err` 为 NULL 或可写。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_groups(
        instance: *const Instance,
        err: *mut *mut c_char,
    ) -> *mut c_char {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            let json = serde_json::to_vec(&instance.control.groups())?;
            Ok(to_cstring(json).into_raw())
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
    }

    /// 默认网络换了，见 include/scepter.h 和 [`scepter::Control::network_changed`]。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_network_changed(instance: *const Instance) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: 调用方保证
            if let Some(instance) = unsafe { instance.as_ref() } {
                instance.control.network_changed();
            }
        }));
    }

    /// 内核各项资源此刻的用量，JSON（[`scepter::Stats`]），见 include/scepter.h。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_stats(
        instance: *const Instance,
        err: *mut *mut c_char,
    ) -> *mut c_char {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            let json = serde_json::to_vec(&instance.control.stats())?;
            Ok(to_cstring(json).into_raw())
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
    }

    /// 首页流量图的数据，JSON（[`scepter::TrafficPage`]），见 include/scepter.h。只读内存。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_traffic(
        instance: *const Instance,
        has_since: bool,
        since: u64,
        err: *mut *mut c_char,
    ) -> *mut c_char {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            let page = instance.control.traffic(has_since.then_some(since));
            Ok(to_cstring(serde_json::to_vec(&page)?).into_raw())
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
    }

    /// 连接表里 `since` 之后的变化，JSON（[`scepter::ConnectionPage`]），见 include/scepter.h。只读内存。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_connections(
        instance: *const Instance,
        since: u64,
        limit: u32,
        with_active: bool,
        err: *mut *mut c_char,
    ) -> *mut c_char {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            let page = instance
                .control
                .connections(since, limit as usize, with_active);
            Ok(to_cstring(serde_json::to_vec(&page)?).into_raw())
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
    }

    /// 请求关闭一条连接：受理了（还活跃）返回 1，没有这条活跃的连接返回 0，`instance` 为 NULL 返回 -1。
    /// 受理不等于已经关闭。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_close_connection(instance: *const Instance, id: u64) -> i32 {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: 调用方保证
            match unsafe { instance.as_ref() } {
                Some(instance) => i32::from(instance.control.close_connection(id)),
                None => -1,
            }
        }))
        .unwrap_or(-1)
    }

    /// 请求关闭现在所有的连接，返回受理了几条；`instance` 为 NULL 返回 -1。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_close_all_connections(instance: *const Instance) -> i64 {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: 调用方保证
            match unsafe { instance.as_ref() } {
                Some(instance) => instance.control.close_all_connections() as i64,
                None => -1,
            }
        }))
        .unwrap_or(-1)
    }

    /// 把 selector 分组 `group` 切换到它的直接成员 `member`。成功返回 0，失败返回 -1。只写内存，不等网络。
    /// 之后的连接用新选择，已有的不受影响。内核不保存选择，App 要自己记下来，下次传给 [`scepter_prepare`](super::scepter_prepare)。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]；`group`、`member` 指向 NUL 结尾的字符串。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_select(
        instance: *const Instance,
        group: *const c_char,
        member: *const c_char,
        err: *mut *mut c_char,
    ) -> i32 {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            // SAFETY: 调用方保证
            let group = unsafe { opt_str(group) }?.context("group 是 NULL")?;
            // SAFETY: 调用方保证
            let member = unsafe { opt_str(member) }?.context("member 是 NULL")?;
            instance.control.select(group, member)?;
            Ok(0)
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(-1)
    }

    /// 现在的出站模式和两个目标，JSON（[`scepter::ModeInfo`]），见 include/scepter.h。只读内存。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_mode(
        instance: *const Instance,
        err: *mut *mut c_char,
    ) -> *mut c_char {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            let json = serde_json::to_vec(&instance.control.mode())?;
            Ok(to_cstring(json).into_raw())
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
    }

    /// 切换出站模式（`rule`、`global`、`direct`）。成功返回 0，失败返回 -1。只写内存。
    /// 内核不保存模式，App 要自己记下来，下次传给 [`scepter_prepare`](super::scepter_prepare)。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]；`mode` 指向 NUL 结尾的字符串。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_set_mode(
        instance: *const Instance,
        mode: *const c_char,
        err: *mut *mut c_char,
    ) -> i32 {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            // SAFETY: 调用方保证
            let mode = unsafe { opt_str(mode) }?.context("mode 是 NULL")?;
            instance.control.set_mode(mode.parse()?);
            Ok(0)
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(-1)
    }

    /// 立即测一个分组（按它的测试条件，selector 用默认的）。放进队列就返回 0，之后 `done` 正好调一次；
    /// 失败返回 -1，`done` 不调。见头文件。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]；`group` 指向 NUL 结尾的字符串；`ctx` 由调用方保证在 `done` 调用之前可用。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_probe(
        instance: *const Instance,
        group: *const c_char,
        done: Option<ProbeFn>,
        ctx: *mut c_void,
        err: *mut *mut c_char,
    ) -> i32 {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            // SAFETY: 调用方保证
            let group = unsafe { opt_str(group) }?.context("group 是 NULL")?;
            let done = done.context("done 是 NULL")?;
            let ctx = ctx as usize;
            instance
                .control
                .probe(group, move |ok| done(ctx as *mut c_void, i32::from(ok)))?;
            Ok(0)
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(-1)
    }

    /// # Safety
    /// `instance` 是 [`scepter_start`] 返回的、还没 stop 过的句柄，或者 NULL。不能在内核的线程上调用（比如 on_exit 里）。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_stop(instance: *mut Instance) {
        if instance.is_null() {
            return;
        }
        // SAFETY: 调用方保证是 scepter_start 返回的、只 stop 一次
        let instance = unsafe { Box::from_raw(instance) };
        let _ = catch_unwind(AssertUnwindSafe(move || {
            let Instance {
                runtime,
                control: _,
                stop,
                done,
            } = *instance;
            // 内核已经自己停下时收不到，不要紧
            let _ = stop.send(());
            // 停止的任务 panic 时发送端被丢掉，recv 返回错误，也算结束
            let _ = done.recv();
            runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
            tracing::info!("内核已停止");
        }));
    }
}

/// # Safety
/// `s` 是本库返回的字符串，或者 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: 调用方保证是 CString::into_raw 得来的
        drop(unsafe { CString::from_raw(s) });
    }
}

// ---------- 工具 ----------

/// 把 panic 也变成错误，不让它穿过 C 边界。出错时记日志（也在保护范围里）。
fn guard<T>(f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    catch_unwind(AssertUnwindSafe(|| {
        let result = f();
        if let Err(e) = &result {
            tracing::error!("{e:#}");
        }
        result
    }))
    .unwrap_or_else(|panic| {
        let msg = panic
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "未知原因".into());
        Err(anyhow!("内核 panic: {msg}"))
    })
}

/// 成功时清空 `*err` 返回值；失败时把错误写进 `*err`，返回 None。不记日志、不会 panic（在 guard 外面调用）。
///
/// # Safety
/// `err` 为 NULL 或可写。
unsafe fn finish<T>(result: anyhow::Result<T>, err: *mut *mut c_char) -> Option<T> {
    let (value, message) = match result {
        Ok(value) => (Some(value), ptr::null_mut()),
        Err(e) => (None, to_cstring(format!("{e:#}").into_bytes()).into_raw()),
    };
    if !err.is_null() {
        // SAFETY: 调用方保证可写
        unsafe { *err = message };
    } else if !message.is_null() {
        // SAFETY: 刚 into_raw 得来
        drop(unsafe { CString::from_raw(message) });
    }
    value
}

/// # Safety
/// `s` 为 NULL 或指向 NUL 结尾的字符串。
unsafe fn opt_str<'a>(s: *const c_char) -> anyhow::Result<Option<&'a str>> {
    if s.is_null() {
        return Ok(None);
    }
    // SAFETY: 调用方保证
    let s = unsafe { CStr::from_ptr(s) };
    s.to_str().map(Some).context("字符串不是 UTF-8")
}

/// 中间的 NUL 换成空格，这样一定能转成 C 字符串。
fn to_cstring(mut bytes: Vec<u8>) -> CString {
    for b in &mut bytes {
        if *b == 0 {
            *b = b' ';
        }
    }
    CString::new(bytes).expect("已经去掉 NUL")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: [{ tag: t, type: tun, system-dns: true, mtu: 1500, auto-route: true, route-exclude: [192.168.0.0/16, 'fd00::/8'] }]
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";

    /// apple/config-ios.yaml 要能通过托管模式的检查，没写的 mtu、limits 用 iOS 的默认值。
    #[test]
    fn ios_sample_config() {
        let text = include_str!("../../apple/config-ios.yaml");
        let config = scepter::Config::parse_with(text, &ne_defaults(true)).unwrap();
        assert_eq!(config.limits.udp_mappings, 512, "iOS 上是受限环境的 limits");
        let prepared =
            scepter::HostedPrepared::new(config, &Default::default(), None, &Default::default())
                .unwrap();
        let tun = prepared.settings();
        assert_eq!(tun.mtu, 4064);
        assert_eq!(tun.routes, vec!["0.0.0.0/0".parse().unwrap()]);
        assert_eq!(
            tun.dns,
            vec!["172.19.0.2".parse::<std::net::IpAddr>().unwrap()]
        );
        // macOS 的 NE：mtu 一样，limits 和桌面一样
        let config = scepter::Config::parse_with(text, &ne_defaults(false)).unwrap();
        assert_eq!(config.limits.udp_mappings, 1024);
    }

    /// 准备一次、取网卡设置、释放（不需要 tokio 运行时）：准备失败时返回 NULL，错误在 `err` 里。
    unsafe fn settings_of(
        config: *const c_char,
        resource_dir: *const c_char,
        cache_dir: *const c_char,
        selections: *const c_char,
        err: *mut *mut c_char,
    ) -> *mut c_char {
        // SAFETY: 调用方保证
        let prepared = unsafe {
            scepter_prepare(
                config,
                resource_dir,
                cache_dir,
                selections,
                ptr::null(),
                ptr::null(),
                err,
            )
        };
        if prepared.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: 刚准备好
        let json = unsafe { scepter_prepared_settings(prepared) };
        // SAFETY: 只释放一次
        unsafe { scepter_prepared_free(prepared) };
        json
    }

    fn take(s: *mut c_char) -> String {
        assert!(!s.is_null());
        let text = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_string();
        unsafe { scepter_string_free(s) };
        text
    }

    #[test]
    fn tun_settings() {
        let config = CString::new(CONFIG).unwrap();
        let mut err = ptr::dangling_mut::<c_char>();
        let json = unsafe {
            settings_of(
                config.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                &mut err,
            )
        };
        assert!(err.is_null(), "成功时清空 err");
        let json: serde_json::Value = serde_json::from_str(&take(json)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "ipv4": {
                    "address": "172.19.0.1",
                    "prefix": 30,
                    "routes": [{ "address": "0.0.0.0", "prefix": 0 }],
                    "exclude": [{ "address": "192.168.0.0", "prefix": 16 }],
                },
                "ipv6": null,
                "mtu": 1500,
                "dns": ["172.19.0.2"],
            })
        );

        let bad = CString::new(CONFIG.replace("auto-route: true", "strict-route: true")).unwrap();
        let json = unsafe {
            settings_of(
                bad.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                &mut err,
            )
        };
        assert!(json.is_null());
        assert!(take(err).contains("strict-route"));
        // err 为 NULL 时不写
        assert!(
            unsafe {
                settings_of(
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null_mut(),
                )
            }
            .is_null()
        );
    }

    /// 规则集的 path 相对传进来的资源目录；没传时只能用 inline。
    #[test]
    fn prepare_resource_dir() {
        let dir = std::env::temp_dir().join(format!("scepter-ffi-rules-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.yaml"),
            "rule-set-version: 1\nentries:\n  domain: a.test\n",
        )
        .unwrap();
        let text = CONFIG.replace(
            "route: { final: direct }",
            "rule-sets: [{ tag: a, path: a.yaml }]\nroute: { final: direct, rules: [{ match: { rule-set: a }, action: { type: route, outbound: direct } }] }",
        );
        let config = CString::new(text).unwrap();
        let root = CString::new(dir.to_str().unwrap()).unwrap();
        let mut err = ptr::null_mut();
        let json = unsafe {
            settings_of(
                config.as_ptr(),
                root.as_ptr(),
                ptr::null(),
                ptr::null(),
                &mut err,
            )
        };
        assert!(err.is_null());
        take(json);
        let json = unsafe {
            settings_of(
                config.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                &mut err,
            )
        };
        assert!(json.is_null());
        assert!(take(err).contains("只能用 inline"));
        // url 的名单：没有缓存目录时报错（不会去下载）
        let remote = CString::new(CONFIG.replace(
            "route: { final: direct }",
            "rule-sets: [{ tag: r, url: 'https://lists.test/r.yaml' }]\nroute: { final: direct }",
        ))
        .unwrap();
        let json = unsafe {
            settings_of(
                remote.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                &mut err,
            )
        };
        assert!(json.is_null());
        assert!(take(err).contains("缓存目录"));
        // 有缓存目录、但还没下载：预检不联网，直接报"还没下载"
        let cache = CString::new(dir.join("cache").to_str().unwrap()).unwrap();
        let json = unsafe {
            settings_of(
                remote.as_ptr(),
                root.as_ptr(),
                cache.as_ptr(),
                ptr::null(),
                &mut err,
            )
        };
        assert!(json.is_null());
        assert!(take(err).contains("还没下载"));
        // 这一轮启动已经取消：拿到缓存的锁后不再读、不再改
        let cancel = scepter_cancel_new();
        unsafe { scepter_cancel_fire(cancel) };
        let prepared = unsafe {
            scepter_prepare(
                remote.as_ptr(),
                root.as_ptr(),
                cache.as_ptr(),
                ptr::null(),
                ptr::null(),
                cancel,
                &mut err,
            )
        };
        assert!(prepared.is_null());
        assert!(take(err).contains("已取消"));
        unsafe { scepter_cancel_free(cancel) };
        // 状态：一份，没有版本
        let json =
            unsafe { scepter_resources(remote.as_ptr(), root.as_ptr(), cache.as_ptr(), &mut err) };
        let status: serde_json::Value = serde_json::from_str(&take(json)).unwrap();
        assert_eq!(status[0]["tag"], "r");
        assert_eq!(status[0]["current"], serde_json::Value::Null);
        // 先触发的取消：更新不会去下载，逐份报"已取消"
        let cancel = scepter_cancel_new();
        unsafe { scepter_cancel_fire(cancel) };
        let json = unsafe {
            scepter_update_resources(
                remote.as_ptr(),
                root.as_ptr(),
                cache.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                cancel,
                &mut err,
            )
        };
        let report: serde_json::Value = serde_json::from_str(&take(json)).unwrap();
        assert_eq!(report["ready"], false);
        assert_eq!(report["missing"][0], "r");
        assert_eq!(report["items"][0]["error"], "已取消");
        unsafe { scepter_cancel_free(cancel) };
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 离线预览：保存的选择生效；选择坏了当作没有；配置错了报错。
    #[test]
    fn config_groups() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds:
  - { tag: direct, type: direct }
groups:
  - { tag: proxy, type: selector, members: [auto, direct] }
  - { tag: auto, type: url-test, members: [direct], ui: { hidden: true } }
route: { final: proxy }";
        let config = CString::new(text).unwrap();
        let preview = |selections: Option<&str>| {
            let selections = selections.map(|s| CString::new(s).unwrap());
            let selections = selections.as_ref().map_or(ptr::null(), |s| s.as_ptr());
            let mut err = ptr::dangling_mut::<c_char>();
            let json = unsafe { scepter_config_groups(config.as_ptr(), selections, &mut err) };
            assert!(err.is_null(), "成功时清空 err");
            serde_json::from_str::<serde_json::Value>(&take(json)).unwrap()
        };
        let direct = serde_json::json!({ "tag": "direct", "type": "direct" });
        let auto = serde_json::json!({
            "tag": "auto", "type": "url-test", "members": [direct], "selected": null, "ui": { "hidden": true },
        });
        // 按书写顺序：proxy 点名了写在后面的 auto，仍排在前面。成员不带 ui
        assert_eq!(
            preview(Some(r#"{"proxy": "direct"}"#)),
            serde_json::json!([{
                "tag": "proxy", "type": "selector",
                "members": [{ "tag": "auto", "type": "url-test" }, direct],
                "selected": "direct",
            }, auto])
        );
        for selections in [
            None,
            Some("not json"),
            Some(r#"[{"group":"proxy","member":"direct"}]"#),
        ] {
            assert_eq!(preview(selections)[0]["selected"], "auto", "{selections:?}");
        }

        let bad = CString::new(text.replace("[auto, direct]", "[auto, nowhere]")).unwrap();
        let mut err = ptr::null_mut();
        assert!(unsafe { scepter_config_groups(bad.as_ptr(), ptr::null(), &mut err) }.is_null());
        assert!(take(err).contains("nowhere"));
        assert!(
            unsafe { scepter_config_groups(ptr::null(), ptr::null(), ptr::null_mut()) }.is_null()
        );
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn start_bad_fd() {
        use super::instance::{scepter_start, scepter_stop};
        let config = CString::new(CONFIG).unwrap();
        let mut err = ptr::null_mut();
        let prepared = unsafe {
            scepter_prepare(
                config.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                &mut err,
            )
        };
        assert!(!prepared.is_null());
        let start = |err: &mut *mut c_char| unsafe {
            scepter_start(prepared, -1, None, ptr::null_mut(), err)
        };
        assert!(start(&mut err).is_null());
        assert!(take(err).contains("tun_fd -1"));
        // 启动失败也取走了：不能再启动，设置照样能读
        assert!(start(&mut err).is_null());
        assert!(take(err).contains("已经启动过"));
        assert!(take(unsafe { scepter_prepared_settings(prepared) }).contains("\"mtu\":1500"));
        unsafe { scepter_prepared_free(prepared) };
        assert!(
            unsafe { scepter_start(ptr::null_mut(), 3, None, ptr::null_mut(), &mut err) }.is_null()
        );
        assert!(take(err).contains("NULL"));
        unsafe { scepter_stop(ptr::null_mut()) };
        unsafe { scepter_prepared_free(ptr::null_mut()) };
    }

    /// 保存的选择坏了不影响启动；NULL 句柄报错而不是崩溃。
    #[cfg(target_vendor = "apple")]
    #[test]
    fn groups_api() {
        use super::instance::{scepter_groups, scepter_select};
        assert!(parse_selections(None).is_empty());
        assert!(parse_selections(Some("not json")).is_empty());
        assert!(parse_selections(Some("[1]")).is_empty());
        let selections = parse_selections(Some(r#"{"proxy": "hk"}"#));
        assert_eq!(selections["proxy"], "hk");

        let mut err = ptr::null_mut();
        assert!(unsafe { scepter_groups(ptr::null(), &mut err) }.is_null());
        assert!(take(err).contains("NULL"));
        let (group, member) = (CString::new("proxy").unwrap(), CString::new("hk").unwrap());
        let result =
            unsafe { scepter_select(ptr::null(), group.as_ptr(), member.as_ptr(), &mut err) };
        assert_eq!(result, -1);
        assert!(take(err).contains("NULL"));
        use super::instance::{
            scepter_close_all_connections, scepter_close_connection, scepter_connections,
            scepter_traffic,
        };
        assert!(unsafe { scepter_connections(ptr::null(), 0, 10, true, &mut err) }.is_null());
        assert!(take(err).contains("NULL"));
        assert!(unsafe { scepter_traffic(ptr::null(), true, 3, &mut err) }.is_null());
        assert!(take(err).contains("NULL"));
        assert_eq!(unsafe { scepter_close_connection(ptr::null(), 1) }, -1);
        assert_eq!(unsafe { scepter_close_all_connections(ptr::null()) }, -1);
    }

    /// 装上日志后：缓冲里有全部日志，回调只收够级别的；游标接着读。
    #[test]
    fn logs_api() {
        extern "C" fn collect(ctx: *mut c_void, level: i32, msg: *const c_char) {
            let seen = unsafe { &*(ctx as *const Mutex<Vec<(i32, String)>>) };
            let msg = unsafe { CStr::from_ptr(msg) }.to_str().unwrap().to_string();
            seen.lock().unwrap().push((level, msg));
        }
        let seen: &Mutex<Vec<(i32, String)>> = Box::leak(Box::new(Mutex::new(Vec::new())));
        let filter = CString::new("info").unwrap();
        let ctx = seen as *const _ as *mut c_void;
        unsafe { scepter_set_logger(Some(collect), ctx, filter.as_ptr(), 2) };
        tracing::info!("logs_api 一条 info");
        tracing::warn!("logs_api 一条 warn");
        tracing::debug!("logs_api 过滤掉的 debug");

        let mut err = ptr::null_mut();
        let page: serde_json::Value =
            serde_json::from_str(&take(unsafe { scepter_logs(0, 1000, &mut err) })).unwrap();
        let mine: Vec<&str> = page["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["message"].as_str().unwrap())
            .filter(|m| m.starts_with("logs_api"))
            .collect();
        assert_eq!(mine, ["logs_api 一条 info", "logs_api 一条 warn"]);
        let next = page["next"].as_u64().unwrap();
        let later: serde_json::Value =
            serde_json::from_str(&take(unsafe { scepter_logs(next, 1000, &mut err) })).unwrap();
        assert!(
            !later["records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["message"].as_str().unwrap().starts_with("logs_api"))
        );

        unsafe { scepter_set_logger(None, ptr::null_mut(), ptr::null(), 0) };
        let got = seen.lock().unwrap();
        let mine: Vec<_> = got
            .iter()
            .filter(|(_, m)| m.starts_with("logs_api"))
            .collect();
        assert_eq!(
            mine,
            [&(2, "logs_api 一条 warn".to_string())],
            "回调只收 WARN 以上"
        );
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn find_utun_without_ne() {
        let mut err = ptr::null_mut();
        assert_eq!(unsafe { scepter_find_utun(&mut err) }, -1);
        assert!(take(err).contains("utun"));
    }
}
