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

// ---------- 输入（docs/design/storage.md 第 5 节） ----------

/// 一次取定的输入（[`scepter_load`]）：解析好的配置和同一刻保存的策略。只读，可以在多个线程上同时用。
pub struct Inputs(scepter::Inputs);

/// 宿主对"持着锁"这段时间的许可，见 include/scepter.h 和 [`scepter::LockGate`]。
#[repr(C)]
pub struct LockGate {
    pub ctx: *mut c_void,
    pub enter: Option<extern "C" fn(ctx: *mut c_void) -> bool>,
    pub leave: Option<extern "C" fn(ctx: *mut c_void)>,
}

// SAFETY: 只在调用它的那个线程上同步地用，不交给别的线程；头文件要求 ctx 在调用期间有效
unsafe impl Sync for LockGate {}

impl scepter::LockGate for LockGate {
    fn enter(&self) -> bool {
        self.enter.is_none_or(|enter| enter(self.ctx))
    }

    fn leave(&self) {
        if let Some(leave) = self.leave {
            leave(self.ctx);
        }
    }
}

/// # Safety
/// `gate` 为 NULL 或在 `'a` 期间有效；`cancel` 同。
unsafe fn access<'a>(gate: *const LockGate, cancel: *const Cancel) -> scepter::Access<'a> {
    scepter::Access {
        // SAFETY: 调用方保证
        gate: unsafe { gate.as_ref() }.map(|g| g as &dyn scepter::LockGate),
        // SAFETY: 调用方保证
        cancel: unsafe { cancel.as_ref() }.map(|c| &c.0),
        ..Default::default()
    }
}

/// 读配置和保存的策略，见 include/scepter.h。没有配置文件时返回 NULL，`*err` 也是 NULL。
///
/// 平台差异只在这里选（docs/design/platform.md「宿主接口」）：macOS 的 NE 没有 iOS 那样的内存上限，先用普通的 limits。
///
/// # Safety
/// `root`、`cache` 指向 NUL 结尾的字符串；`gate` 为 NULL 或调用期间有效；
/// `cancel` 为 NULL 或 [`scepter_cancel_new`] 返回的、调用期间不释放的句柄；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_load(
    root: *const c_char,
    cache: *const c_char,
    gate: *const LockGate,
    cancel: *const Cancel,
    err: *mut *mut c_char,
) -> *mut Inputs {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let root = unsafe { opt_str(root) }?.context("root 是 NULL")?;
        // SAFETY: 调用方保证
        let cache = unsafe { opt_str(cache) }?.context("cache 是 NULL")?;
        // SAFETY: 调用方保证
        let access = unsafe { access(gate, cancel) };
        let defaults = ne_defaults(cfg!(target_os = "ios"));
        let inputs = scepter::FileSource::shared(root, cache)?.load_with(&defaults, access)?;
        Ok(inputs.map_or(ptr::null_mut(), |i| Box::into_raw(Box::new(Inputs(i)))))
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

/// 释放。NULL 时什么都不做。交给 [`scepter_prepare`] 的已经被取走，不能再释放。
///
/// # Safety
/// `inputs` 为 NULL 或 [`scepter_load`] 返回的、还没释放的句柄，释放时没有别的调用在用它。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_inputs_free(inputs: *mut Inputs) {
    if !inputs.is_null() {
        // SAFETY: 调用方保证
        drop(unsafe { Box::from_raw(inputs) });
    }
}

/// 把配置文件原始字节的 SHA-256 写进 `out`（32 字节）。
///
/// # Safety
/// `inputs` 是 [`scepter_load`] 返回的、还没释放的句柄；`out` 可写 32 字节。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_inputs_digest(inputs: *const Inputs, out: *mut u8) {
    // SAFETY: 调用方保证
    if let Some(digest) = unsafe { inputs.as_ref() }.and_then(|i| i.0.digest()) {
        // SAFETY: 调用方保证
        unsafe { ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
    }
}

/// # Safety
/// `inputs` 为 NULL 或 [`scepter_load`] 返回的、`'a` 期间不释放的句柄。
unsafe fn inputs_ref<'a>(inputs: *const Inputs) -> anyhow::Result<&'a scepter::Inputs> {
    // SAFETY: 调用方保证
    unsafe { inputs.as_ref() }
        .map(|i| &i.0)
        .context("inputs 是 NULL")
}

/// 不需要实例：启动时的分组和出站模式，见 include/scepter.h 和 [`scepter::Inputs::preview`]。
///
/// # Safety
/// `inputs` 是 [`scepter_load`] 返回的、调用期间不释放的句柄；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_preview(
    inputs: *const Inputs,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let preview = unsafe { inputs_ref(inputs) }?.preview()?;
        Ok(to_cstring(serde_json::to_vec(&preview)?).into_raw())
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

/// 预选：0 写好了，1 配置文件已经换了（没有写），-1 失败。
///
/// # Safety
/// 同 [`scepter_preselect`]。
unsafe fn preselect(
    inputs: *const Inputs,
    choice: impl FnOnce() -> anyhow::Result<scepter::Choice>,
    gate: *const LockGate,
    err: *mut *mut c_char,
) -> i32 {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let (inputs, access) = unsafe { (inputs_ref(inputs)?, access(gate, ptr::null())) };
        Ok(match inputs.preselect(&choice()?, access)? {
            scepter::Preselected::Saved => 0,
            scepter::Preselected::ConfigChanged => 1,
        })
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(-1)
}

/// 实例没在运行时预先切换一个 selector 分组，见 include/scepter.h。
///
/// # Safety
/// `inputs` 是 [`scepter_load`] 返回的、调用期间不释放的句柄；`group`、`member` 指向 NUL 结尾的字符串；
/// `gate` 为 NULL 或调用期间有效；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_preselect(
    inputs: *const Inputs,
    group: *const c_char,
    member: *const c_char,
    gate: *const LockGate,
    err: *mut *mut c_char,
) -> i32 {
    let choice = || {
        Ok(scepter::Choice::Member {
            // SAFETY: 调用方保证
            group: unsafe { opt_str(group) }?.context("group 是 NULL")?.into(),
            // SAFETY: 调用方保证
            member: unsafe { opt_str(member) }?
                .context("member 是 NULL")?
                .into(),
        })
    };
    // SAFETY: 调用方保证
    unsafe { preselect(inputs, choice, gate, err) }
}

/// 同 [`scepter_preselect`]，预先切换出站模式。
///
/// # Safety
/// 同 [`scepter_preselect`]；`mode` 指向 NUL 结尾的字符串。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_preselect_mode(
    inputs: *const Inputs,
    mode: *const c_char,
    gate: *const LockGate,
    err: *mut *mut c_char,
) -> i32 {
    let choice = || {
        // SAFETY: 调用方保证
        let mode = unsafe { opt_str(mode) }?.context("mode 是 NULL")?;
        Ok(scepter::Choice::Mode(mode.parse()?))
    };
    // SAFETY: 调用方保证
    unsafe { preselect(inputs, choice, gate, err) }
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
/// `inputs` 是 [`scepter_load`] 返回的、还没释放的句柄，不管成败都被取走，之后不能再用、再释放；
/// `cancel` 为 NULL 或 [`scepter_cancel_new`] 返回的、调用期间不释放的句柄；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_prepare(
    inputs: *mut Inputs,
    cancel: *const Cancel,
    err: *mut *mut c_char,
) -> *mut Prepared {
    let result = guard(|| {
        anyhow::ensure!(!inputs.is_null(), "inputs 是 NULL");
        // SAFETY: 调用方交出所有权
        let inputs = unsafe { Box::from_raw(inputs) }.0;
        // SAFETY: 调用方保证
        let cancel = unsafe { cancel.as_ref() }
            .map(|c| c.0.clone())
            .unwrap_or_default();
        let prepared = scepter::HostedPrepared::new(inputs, &cancel)?;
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
/// `inputs` 是 [`scepter_load`] 返回的、调用期间不释放的句柄；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_resources(
    inputs: *const Inputs,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let inputs = unsafe { inputs_ref(inputs) }?;
        let json = serde_json::to_string(&inputs.resource_status()?)?;
        Ok(to_cstring(json.into_bytes()).into_raw())
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

/// 更新远程规则集：下载、只写成候选版本，下次启动换上。会阻塞（联网），在普通线程上调用。不需要实例，不开隧道也行。
/// 返回 JSON 报告，格式见 `include/scepter.h`。
///
/// # Safety
/// `inputs` 是 [`scepter_load`] 返回的、调用期间不释放的句柄；`tags` 为 NULL 或指向 NUL 结尾的字符串；
/// `cancel` 为 NULL 或 [`scepter_cancel_new`] 返回的、调用期间不会释放的句柄；`err` 为 NULL 或可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_update_resources(
    inputs: *const Inputs,
    tags: *const c_char,
    all: i32,
    cancel: *const Cancel,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let inputs = unsafe { inputs_ref(inputs) }?;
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
            .block_on(inputs.update_resources(scepter::UpdateRequest {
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

// ---------- 实例 ----------

/// 内核实例。托管模式只支持 Apple 系统（见 `Instance::start_hosted`）。
#[cfg(target_vendor = "apple")]
mod instance {
    use std::sync::{PoisonError, mpsc};
    use std::time::Duration;

    use tokio::runtime::Runtime;
    use tokio::sync::oneshot;

    use super::*;

    /// 停止时最多等内核多久停干净（正常是毫秒级）。等不到也返回：回调在这之前已经全部关掉，不会再调用宿主，
    /// 剩下的任务交给运行时的关闭超时。
    const STOP_TIMEOUT: Duration = Duration::from_secs(3);
    /// 停止时等运行时里剩下的任务（比如阻塞的 DNS 解析）多久。内核的任务在这之前已经全部结束。
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

    pub type ExitFn = extern "C" fn(ctx: *mut c_void, msg: *const c_char);
    pub type ProbeFn = extern "C" fn(ctx: *mut c_void, ok: i32);
    pub type TunWriteFn =
        extern "C" fn(ctx: *mut c_void, packets: *const Packet, count: usize) -> bool;
    pub type TunResumeFn = extern "C" fn(ctx: *mut c_void, pause_id: u64);

    /// 一个 IP 包（`scepter_packet`）。
    #[repr(C)]
    pub struct Packet {
        data: *const u8,
        len: usize,
        family: i32,
    }

    /// 宿主收发包的回调表（`scepter_tun_flow`）。
    #[repr(C)]
    pub struct TunFlow {
        write: Option<TunWriteFn>,
        resume: Option<TunResumeFn>,
        ctx: *mut c_void,
    }

    /// `scepter_tun_input` 的结果（`scepter_tun_result`）。
    #[repr(C)]
    #[derive(Debug, PartialEq, Eq)]
    pub struct TunResult {
        accepted: usize,
        pause_id: u64,
        status: u32,
    }

    /// `scepter_tun_status`。
    const TUN_READY: u32 = 0;
    const TUN_PAUSED: u32 = 1;
    const TUN_CLOSED: u32 = 2;
    const TUN_INVALID: u32 = 3;

    /// Darwin 的 `AF_INET`、`AF_INET6`（sys/socket.h）：NEPacketTunnelFlow 的协议族就是它们。
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 30;

    /// 按 IP 头的版本算出包的协议族。
    fn family(packet: &[u8]) -> Option<i32> {
        match packet.first()? >> 4 {
            4 => Some(AF_INET),
            6 => Some(AF_INET6),
            _ => None,
        }
    }

    impl Packet {
        /// 宿主交来的包。描述不对（空指针、空包、超长、协议族和 IP 头对不上）时是 None，内核当非法包丢掉。
        ///
        /// # Safety
        /// `data` 不是 NULL 时指向 `len` 个可读的字节，调用期间有效。
        unsafe fn bytes(&self) -> Option<&[u8]> {
            if self.data.is_null() || self.len == 0 || self.len > usize::from(u16::MAX) {
                return None;
            }
            // SAFETY: 调用方保证；长度已经检查过不超过 64 KiB
            let bytes = unsafe { std::slice::from_raw_parts(self.data, self.len) };
            (family(bytes) == Some(self.family)).then_some(bytes)
        }
    }

    /// 数据面句柄（`scepter_tun_port`）：和内核共用一个 `TunPort`，可以在任何线程上用。
    pub struct Port(Arc<scepter::TunPort>);

    /// 宿主的回调。`ctx` 存成整数：裸指针不是 Send / Sync，能不能在内核的线程上用由宿主保证（见头文件）。
    struct FlowHost {
        write: TunWriteFn,
        resume: TunResumeFn,
        ctx: usize,
    }

    impl scepter::TunHost for FlowHost {
        fn write(&self, packets: &scepter::Packets<'_>) -> bool {
            let packets: Vec<Packet> = packets
                .iter()
                .map(|p| Packet {
                    data: p.as_ptr(),
                    len: p.len(),
                    family: family(p).unwrap_or(0),
                })
                .collect();
            (self.write)(self.ctx as *mut c_void, packets.as_ptr(), packets.len())
        }

        fn resume(&self, pause_id: u64) {
            (self.resume)(self.ctx as *mut c_void, pause_id);
        }
    }

    /// App 拿到的句柄。
    pub struct Instance {
        runtime: Runtime,
        /// 查看、切换分组。内核本身被移进了等待它结束的任务里。
        control: scepter::Control,
        /// 发送（或者 drop）就让内核停下。
        stop: oneshot::Sender<()>,
        /// 内核停干净后收到。
        done: mpsc::Receiver<()>,
        /// 包流，停止时先关掉它。
        port: Arc<scepter::TunPort>,
        /// 内核自己停下时的通知。停止时取走，之后不再调用。
        exit: Arc<Mutex<Option<Exit>>>,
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
    /// `flow` 为 NULL 或指向回调表，`flow->ctx` 和 `exit_ctx` 由调用方保证在 `scepter_stop` 返回之前一直可用；
    /// `port` 为 NULL 或可写；`err` 为 NULL 或可写。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_start(
        prepared: *mut super::Prepared,
        flow: *const TunFlow,
        on_exit: Option<ExitFn>,
        exit_ctx: *mut c_void,
        port: *mut *mut Port,
        err: *mut *mut c_char,
    ) -> *mut Instance {
        if !port.is_null() {
            // SAFETY: 调用方保证可写
            unsafe { *port = ptr::null_mut() };
        }
        let exit = Arc::new(Mutex::new(Some(Exit {
            on_exit,
            ctx: exit_ctx as usize,
        })));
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
            // SAFETY: 调用方保证
            let flow = unsafe { flow.as_ref() }.context("flow 是 NULL")?;
            let (Some(write), Some(resume)) = (flow.write, flow.resume) else {
                anyhow::bail!("flow 的 write、resume 不能是 NULL");
            };
            anyhow::ensure!(!port.is_null(), "port 是 NULL");
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("scepter")
                .enable_all()
                .build()
                .context("创建 tokio 运行时失败")?;
            let tun = scepter::TunPort::new(FlowHost {
                write,
                resume,
                ctx: flow.ctx as usize,
            });
            let instance =
                match runtime.block_on(scepter::Instance::start_hosted(prepared, tun.clone())) {
                    Ok(instance) => instance,
                    Err(e) => {
                        // 启动失败返回之后也不能再回调宿主
                        tun.close();
                        return Err(e);
                    }
                };
            let control = instance.control();
            let (stop, mut stopped) = oneshot::channel();
            let (done_tx, done) = mpsc::channel();
            let exited = exit.clone();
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
                    // 拿着锁回调：scepter_stop 拿到锁、取走它之后就不会再调用
                    let exit = exited.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(exit) = &*exit {
                        exit.call(&msg);
                    }
                }
                let _ = done_tx.send(());
            });
            // SAFETY: 上面检查过不是 NULL，调用方保证可写
            unsafe { *port = Box::into_raw(Box::new(Port(tun.clone()))) };
            Ok(Box::into_raw(Box::new(Instance {
                runtime,
                control,
                stop,
                done,
                port: tun,
                exit,
            })))
        });
        // SAFETY: 调用方保证
        unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
    }

    /// 宿主读到的一批包交给内核，见头文件。
    ///
    /// # Safety
    /// `port` 为 NULL 或 [`scepter_start`] 给的、还没释放的句柄；`packets` 为 NULL 或指向 `count` 个描述，
    /// 每个描述的 `data` 指向 `len` 个可读的字节，调用期间有效。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_tun_input(
        port: *mut Port,
        packets: *const Packet,
        count: usize,
    ) -> TunResult {
        let invalid = || TunResult {
            accepted: 0,
            pause_id: 0,
            status: TUN_INVALID,
        };
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: 调用方保证
            let Some(port) = (unsafe { port.as_ref() }) else {
                return invalid();
            };
            let packets: &[Packet] = match (packets.is_null(), count) {
                (_, 0) => &[],
                (true, _) => return invalid(),
                // SAFETY: 调用方保证指向 count 个描述
                (false, _) => unsafe { std::slice::from_raw_parts(packets, count) },
            };
            // SAFETY: 调用方保证每个描述指向的内容可读
            let input = port.0.input(packets.iter().map(|p| unsafe { p.bytes() }));
            let (pause_id, status) = match input.status {
                scepter::TunStatus::Ready => (0, TUN_READY),
                scepter::TunStatus::Paused(id) => (id, TUN_PAUSED),
                scepter::TunStatus::Closed => (0, TUN_CLOSED),
            };
            TunResult {
                accepted: input.accepted,
                pause_id,
                status,
            }
        }))
        .unwrap_or_else(|_| invalid())
    }

    /// 释放数据面句柄。NULL 时什么都不做。
    ///
    /// # Safety
    /// `port` 为 NULL 或 [`scepter_start`] 给的、还没释放的句柄，释放时没有别的调用在用它。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_tun_port_free(port: *mut Port) {
        if !port.is_null() {
            // SAFETY: 调用方保证
            drop(unsafe { Box::from_raw(port) });
        }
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

    /// 内核各项资源此刻的用量，JSON（[`scepter::Stats`]），加上包流的计数（`packet_flow`，
    /// [`scepter::PacketFlowStats`]），见 include/scepter.h。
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
            let mut json = serde_json::to_value(instance.control.stats())?;
            json["packet_flow"] = serde_json::to_value(instance.port.stats())?;
            Ok(to_cstring(serde_json::to_vec(&json)?).into_raw())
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

    /// 把 selector 分组 `group` 切换到它的直接成员 `member`。切换了返回 0，没有切换返回 -1。
    /// 之后的连接用新选择，已有的不受影响。切换后由内核保存；没能保存时返回值仍是 0，原因写进 `*save_error`。
    /// 会阻塞（等锁最多 2 秒，写盘）。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]；`group`、`member` 指向 NUL 结尾的字符串。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_select(
        instance: *const Instance,
        group: *const c_char,
        member: *const c_char,
        save_error: *mut *mut c_char,
        err: *mut *mut c_char,
    ) -> i32 {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            // SAFETY: 调用方保证
            let group = unsafe { opt_str(group) }?.context("group 是 NULL")?;
            // SAFETY: 调用方保证
            let member = unsafe { opt_str(member) }?.context("member 是 NULL")?;
            instance.control.select(group, member)
        });
        // SAFETY: 调用方保证
        unsafe { switched(result, save_error, err) }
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

    /// 切换出站模式（`rule`、`global`、`direct`）。返回值、保存、阻塞同 [`scepter_select`]。
    ///
    /// # Safety
    /// 同 [`scepter_groups`]；`mode` 指向 NUL 结尾的字符串。
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn scepter_set_mode(
        instance: *const Instance,
        mode: *const c_char,
        save_error: *mut *mut c_char,
        err: *mut *mut c_char,
    ) -> i32 {
        let result = guard(|| {
            // SAFETY: 调用方保证
            let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
            // SAFETY: 调用方保证
            let mode = unsafe { opt_str(mode) }?.context("mode 是 NULL")?;
            instance.control.set_mode(mode.parse()?)
        });
        // SAFETY: 调用方保证
        unsafe { switched(result, save_error, err) }
    }

    /// 切换的结果：没有切换写 `err`、返回 -1；切换了返回 0，没能保存的原因写进 `save_error`。
    ///
    /// # Safety
    /// `save_error`、`err` 为 NULL 或可写。
    unsafe fn switched(
        result: anyhow::Result<scepter::Persistence>,
        save_error: *mut *mut c_char,
        err: *mut *mut c_char,
    ) -> i32 {
        let unsaved = match &result {
            Ok(scepter::Persistence::Failed(e)) => Err(anyhow::anyhow!("{e}")),
            _ => Ok(()),
        };
        // SAFETY: 调用方保证
        unsafe {
            finish(unsaved, save_error);
            finish(result, err).map_or(-1, |_| 0)
        }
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

    /// 停止的顺序见头文件：先关包流（等在途的回调返回），再停内核（等有上限），最后不再通知 on_exit。
    /// 返回后不会再调用宿主的任何回调。
    ///
    /// # Safety
    /// `instance` 是 [`scepter_start`] 返回的、还没 stop 过的句柄，或者 NULL。不能在内核的线程上调用（比如回调里）。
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
                port,
                exit,
            } = *instance;
            // 之后 scepter_tun_input 返回 CLOSED；在途的回调返回后不再调用宿主的包流回调
            port.close();
            // 内核已经自己停下时收不到，不要紧
            let _ = stop.send(());
            // 停止的任务 panic 时发送端被丢掉，recv 返回 Disconnected，也算结束
            if let Err(mpsc::RecvTimeoutError::Timeout) = done.recv_timeout(STOP_TIMEOUT) {
                tracing::error!("内核 {} 秒内没有停干净，不再等", STOP_TIMEOUT.as_secs());
            }
            // 正在调用的 on_exit 返回后才拿得到锁，之后不再调用
            exit.lock().unwrap_or_else(PoisonError::into_inner).take();
            runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
            tracing::info!("内核已停止");
        }));
    }

    #[cfg(test)]
    mod tests {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Condvar;
        use std::time::Instant;

        use super::*;

        /// 测试用的宿主：记下写出的包、恢复的通知。回调里不能 panic（跨不过 C 边界），只记录。
        #[derive(Default)]
        struct Recorder {
            state: Mutex<Recorded>,
            changed: Condvar,
        }

        #[derive(Default)]
        struct Recorded {
            /// 写出的包和它的协议族。
            written: Vec<(Vec<u8>, i32)>,
            resumes: Vec<u64>,
            calls: usize,
        }

        impl Recorder {
            fn ctx(&self) -> *mut c_void {
                self as *const Self as *mut c_void
            }

            fn flow(&self) -> TunFlow {
                TunFlow {
                    write: Some(record_write),
                    resume: Some(record_resume),
                    ctx: self.ctx(),
                }
            }

            /// 等到 `f` 有结果，最多 5 秒。
            fn wait<T>(&self, mut f: impl FnMut(&mut Recorded) -> Option<T>) -> T {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut state = self.state.lock().unwrap();
                loop {
                    if let Some(value) = f(&mut state) {
                        return value;
                    }
                    let left = deadline.saturating_duration_since(Instant::now());
                    assert!(!left.is_zero(), "等不到回调");
                    state = self.changed.wait_timeout(state, left).unwrap().0;
                }
            }

            fn calls(&self) -> usize {
                self.state.lock().unwrap().calls
            }
        }

        extern "C" fn record_write(ctx: *mut c_void, packets: *const Packet, count: usize) -> bool {
            // SAFETY: ctx 是测试里活着的 Recorder；packets 指向 count 个描述，回调期间有效
            let recorder = unsafe { &*(ctx as *const Recorder) };
            let packets = unsafe { std::slice::from_raw_parts(packets, count) };
            let mut state = recorder.state.lock().unwrap();
            state.calls += 1;
            for p in packets {
                // SAFETY: 同上
                let data = unsafe { std::slice::from_raw_parts(p.data, p.len) };
                state.written.push((data.to_vec(), p.family));
            }
            recorder.changed.notify_all();
            true
        }

        extern "C" fn record_resume(ctx: *mut c_void, pause_id: u64) {
            // SAFETY: 同 record_write
            let recorder = unsafe { &*(ctx as *const Recorder) };
            let mut state = recorder.state.lock().unwrap();
            state.calls += 1;
            state.resumes.push(pause_id);
            recorder.changed.notify_all();
        }

        fn take(s: *mut c_char) -> String {
            assert!(!s.is_null());
            let text = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_string();
            unsafe { super::super::scepter_string_free(s) };
            text
        }

        fn prepare(config: &str) -> *mut super::super::Prepared {
            use std::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("scepter-ffi-instance-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("config.yaml"), config).unwrap();
            let root = CString::new(dir.to_str().unwrap()).unwrap();
            let mut err = ptr::null_mut();
            let inputs = unsafe {
                super::super::scepter_load(
                    root.as_ptr(),
                    root.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    &mut err,
                )
            };
            assert!(!inputs.is_null(), "{}", take(err));
            let prepared = unsafe { super::super::scepter_prepare(inputs, ptr::null(), &mut err) };
            // 启动不再读文件
            std::fs::remove_dir_all(&dir).unwrap();
            assert!(!prepared.is_null(), "{}", take(err));
            prepared
        }

        fn packet(data: &[u8], family: i32) -> Packet {
            Packet {
                data: data.as_ptr(),
                len: data.len(),
                family,
            }
        }

        const CONFIG: &str =
            "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: [{ tag: t, type: tun, address: [192.0.2.1/30] }]
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";

        /// 参数不对时启动失败、不给数据面句柄；启动失败也取走了准备好的实例，网卡设置照样能读。找不到隧道的网卡时
        /// 明确失败。NULL 的句柄停止、释放时什么都不做。
        #[test]
        fn start_bad_arguments() {
            let recorder = Recorder::default();
            let flow = recorder.flow();
            let mut err = ptr::null_mut();
            let mut port = ptr::dangling_mut::<Port>();
            let prepared = prepare(CONFIG);
            let start = |prepared,
                         flow: *const TunFlow,
                         port: *mut *mut Port,
                         err: &mut *mut c_char| unsafe {
                scepter_start(prepared, flow, None, ptr::null_mut(), port, err)
            };
            assert!(start(prepared, ptr::null(), &mut port, &mut err).is_null());
            assert!(take(err).contains("flow 是 NULL"));
            assert!(port.is_null(), "失败时置成 NULL");
            assert!(start(prepared, &flow, &mut port, &mut err).is_null());
            assert!(take(err).contains("已经启动过"));
            // 启动失败也取走了内容：网卡设置照样能读（没写 mtu，是 NE 的默认值）
            let settings = take(unsafe { super::super::scepter_prepared_settings(prepared) });
            assert!(settings.contains("\"mtu\":4064"), "{settings}");
            unsafe { super::super::scepter_prepared_free(prepared) };

            let prepared = prepare(CONFIG);
            let half = TunFlow {
                write: None,
                ..recorder.flow()
            };
            assert!(start(prepared, &half, &mut port, &mut err).is_null());
            assert!(take(err).contains("write、resume"));
            unsafe { super::super::scepter_prepared_free(prepared) };

            let prepared = prepare(CONFIG);
            assert!(start(prepared, &flow, ptr::null_mut(), &mut err).is_null());
            assert!(take(err).contains("port 是 NULL"));
            unsafe { super::super::scepter_prepared_free(prepared) };

            // 192.0.2.1 不在任何网卡上：找不到隧道的网卡，不退回去绑所有网卡
            let prepared = prepare(CONFIG);
            assert!(start(prepared, &flow, &mut port, &mut err).is_null());
            assert!(take(err).contains("找不到"));
            assert!(port.is_null());
            unsafe { super::super::scepter_prepared_free(prepared) };
            assert_eq!(recorder.calls(), 0);

            assert!(start(ptr::null_mut(), &flow, &mut port, &mut err).is_null());
            assert!(take(err).contains("NULL"));
            unsafe { scepter_stop(ptr::null_mut()) };
            unsafe { super::super::scepter_prepared_free(ptr::null_mut()) };
        }

        /// 描述不对的包算接受了、丢掉；参数不对返回 INVALID；关闭后返回 CLOSED。
        #[test]
        fn tun_input_contract() {
            let recorder = Recorder::default();
            let port = Box::into_raw(Box::new(Port(scepter::TunPort::new(FlowHost {
                write: record_write,
                resume: record_resume,
                ctx: recorder.ctx() as usize,
            }))));
            let mut v4 = vec![0u8; 20];
            v4[0] = 0x45;
            let mut v6 = vec![0u8; 40];
            v6[0] = 0x60;
            let packets = [
                packet(&v4, AF_INET),
                packet(&v6, AF_INET),
                Packet {
                    data: ptr::null(),
                    len: 20,
                    family: AF_INET,
                },
                packet(&v4[..0], AF_INET),
                packet(&v6, AF_INET6),
            ];
            let input = |port, packets: *const Packet, count| unsafe {
                scepter_tun_input(port, packets, count)
            };
            assert_eq!(
                input(port, packets.as_ptr(), packets.len()),
                TunResult {
                    accepted: 5,
                    pause_id: 0,
                    status: TUN_READY
                }
            );
            assert_eq!(unsafe { &*port }.0.stats().invalid, 3);
            assert_eq!(
                input(ptr::null_mut(), packets.as_ptr(), 1).status,
                TUN_INVALID
            );
            assert_eq!(input(port, ptr::null(), 1).status, TUN_INVALID);
            assert_eq!(
                input(port, ptr::null(), 0),
                TunResult {
                    accepted: 0,
                    pause_id: 0,
                    status: TUN_READY
                }
            );
            unsafe { &*port }.0.close();
            assert_eq!(
                input(port, packets.as_ptr(), 1),
                TunResult {
                    accepted: 0,
                    pause_id: 0,
                    status: TUN_CLOSED
                }
            );
            unsafe { scepter_tun_port_free(port) };
            unsafe { scepter_tun_port_free(ptr::null_mut()) };
            assert_eq!(recorder.calls(), 0);
        }

        /// 本机的一个局域网 IPv4 地址（有默认路由时）。
        fn lan_ipv4() -> Option<Ipv4Addr> {
            let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
            socket.connect("192.0.2.1:9").ok()?;
            match socket.local_addr().ok()?.ip() {
                IpAddr::V4(ip)
                    if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() =>
                {
                    Some(ip)
                }
                _ => None,
            }
        }

        /// 一个 IPv4 的 DNS 查询（问 example.com 的 A 记录），UDP 校验和不算（IPv4 允许）。
        fn dns_query(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
            let mut dns = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
            dns.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
            let udp_len = 8 + dns.len();
            let total = 20 + udp_len;
            let mut packet = vec![
                0x45,
                0,
                (total >> 8) as u8,
                total as u8,
                0,
                0,
                0,
                0,
                64,
                17,
                0,
                0,
            ];
            packet.extend_from_slice(&src.octets());
            packet.extend_from_slice(&dst.octets());
            packet.extend_from_slice(&[
                0x13,
                0x88,
                0,
                53,
                (udp_len >> 8) as u8,
                udp_len as u8,
                0,
                0,
            ]);
            packet.extend_from_slice(&dns);
            packet
        }

        /// 经 C 接口走一遍：交一大批包过了高水位、暂停，内核排空后带着同一个 id 通知继续；system-dns 的查询
        /// 经写回调答回来；scepter_stats 里有包流的计数；停止后输入返回 CLOSED，不再回调。要一个真的网卡地址给
        /// 系统协议栈的监听，没有时跳过。
        #[test]
        fn packet_flow_end_to_end() {
            let Some(ip) = lan_ipv4().filter(|ip| u32::from(*ip) & 0xffff != 0xfffe) else {
                eprintln!("跳过：没有可用的局域网地址");
                return;
            };
            let peer = Ipv4Addr::from(u32::from(ip) + 1);
            let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let dns = upstream.local_addr().unwrap();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1500];
                while let Ok((n, from)) = upstream.recv_from(&mut buf) {
                    let mut answer = buf[..n].to_vec();
                    answer[2] |= 0x80;
                    answer[7] = 1;
                    answer.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1,
                    ]);
                    let _ = upstream.send_to(&answer, from);
                }
            });
            let prepared = prepare(&format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: t, type: tun, system-dns: true, mtu: 1500, address: ['{ip}/16'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
            ));
            let recorder = Recorder::default();
            let flow = recorder.flow();
            let (mut port, mut err) = (ptr::null_mut(), ptr::null_mut());
            let instance = unsafe {
                scepter_start(prepared, &flow, None, ptr::null_mut(), &mut port, &mut err)
            };
            assert!(!instance.is_null(), "{}", take(err));
            unsafe { super::super::scepter_prepared_free(prepared) };

            // 256 个 2 KiB 的包（解析不出来，内核收下就丢）：正好放满，过了高水位
            let junk: Vec<Vec<u8>> = (0..256)
                .map(|_| {
                    let mut p = vec![0u8; 2048];
                    p[0] = 0x45;
                    p
                })
                .collect();
            let packets: Vec<Packet> = junk.iter().map(|p| packet(p, AF_INET)).collect();
            let result = unsafe { scepter_tun_input(port, packets.as_ptr(), packets.len()) };
            assert_eq!(
                result,
                TunResult {
                    accepted: 256,
                    pause_id: 1,
                    status: TUN_PAUSED
                }
            );
            recorder.wait(|r| (!r.resumes.is_empty()).then_some(()));
            assert_eq!(recorder.state.lock().unwrap().resumes, [1]);

            // 第一包的目标不可转发。等第二包的应答后，两包的统计都能读到。
            let filtered = dns_query(ip, Ipv4Addr::LOCALHOST);
            let query = dns_query(ip, peer);
            let batch = [packet(&filtered, AF_INET), packet(&query, AF_INET)];
            let result = unsafe { scepter_tun_input(port, batch.as_ptr(), batch.len()) };
            assert_eq!(result.status, TUN_READY);
            let (answer, family) = recorder.wait(|r| r.written.pop());
            assert_eq!(family, AF_INET);
            assert_eq!(
                (&answer[12..16], &answer[16..20]),
                (&peer.octets()[..], &ip.octets()[..])
            );
            assert!(answer.ends_with(&[127, 0, 0, 1]));

            let mut err = ptr::null_mut();
            let stats: serde_json::Value =
                serde_json::from_str(&take(unsafe { scepter_stats(instance, &mut err) })).unwrap();
            assert_eq!(stats["udp_tun_received"], 2);
            assert_eq!(stats["udp_tun_filtered"], 1);
            assert_eq!(stats["udp_socks_received"], 0);
            assert_eq!(stats["udp_hy2_datagram_pressure_rejects"], 0);
            assert_eq!(stats["udp_client_send_failures"], 0);
            let flow = &stats["packet_flow"];
            assert_eq!(
                (&flow["inputs"], &flow["input_packets"], &flow["pauses"]),
                (&2.into(), &258.into(), &1.into()),
                "{stats}"
            );
            assert_eq!(flow["queue_peak_packets"], 256);
            assert_eq!(
                (&flow["writes"], &flow["write_packets"]),
                (&1.into(), &1.into())
            );
            assert!(stats["udp_mappings"].is_u64(), "内核的计数还在");

            unsafe { scepter_stop(instance) };
            let calls = recorder.calls();
            let result = unsafe { scepter_tun_input(port, &packet(&query, AF_INET), 1) };
            assert_eq!(result.status, TUN_CLOSED);
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(recorder.calls(), calls, "停止后不再回调");
            unsafe { scepter_tun_port_free(port) };
        }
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
        let prepared = scepter::HostedPrepared::new(config, &Default::default()).unwrap();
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

    /// 一个临时的数据目录，drop 时删掉。
    struct Dir(std::path::PathBuf);

    impl Dir {
        fn new(name: &str, config: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("scepter-ffi-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let dir = Dir(dir);
            dir.write("config.yaml", config);
            dir
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.0.join(name), text).unwrap();
        }

        fn load(&self, gate: *const LockGate, err: *mut *mut c_char) -> *mut Inputs {
            let root = CString::new(self.0.to_str().unwrap()).unwrap();
            let cache = CString::new(self.0.join("cache").to_str().unwrap()).unwrap();
            unsafe { scepter_load(root.as_ptr(), cache.as_ptr(), gate, ptr::null(), err) }
        }

        fn inputs(&self) -> *mut Inputs {
            let mut err = ptr::null_mut();
            let inputs = self.load(ptr::null(), &mut err);
            assert!(!inputs.is_null(), "{}", take(err));
            inputs
        }

        /// 准备一次、取网卡设置、释放（不需要 tokio 运行时）：准备失败时返回 NULL，错误在 `err` 里。
        fn settings(&self, err: *mut *mut c_char) -> *mut c_char {
            let prepared = unsafe { scepter_prepare(self.inputs(), ptr::null(), err) };
            if prepared.is_null() {
                return ptr::null_mut();
            }
            let json = unsafe { scepter_prepared_settings(prepared) };
            unsafe { scepter_prepared_free(prepared) };
            json
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn take(s: *mut c_char) -> String {
        assert!(!s.is_null());
        let text = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_string();
        unsafe { scepter_string_free(s) };
        text
    }

    #[test]
    fn tun_settings() {
        let mut err = ptr::dangling_mut::<c_char>();
        let json = Dir::new("tun", CONFIG).settings(&mut err);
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

        let bad = Dir::new(
            "bad",
            &CONFIG.replace("auto-route: true", "strict-route: true"),
        );
        assert!(bad.settings(&mut err).is_null());
        assert!(take(err).contains("strict-route"));
        // err 为 NULL 时不写
        assert!(
            unsafe { scepter_prepare(ptr::null_mut(), ptr::null(), ptr::null_mut()) }.is_null()
        );
    }

    /// 规则集的 path 相对数据目录；url 的名单没下载时启动报错、不联网；取消。
    #[test]
    fn prepare_resources() {
        let mut err = ptr::null_mut();
        let dir = Dir::new(
            "path",
            &CONFIG.replace(
                "route: { final: direct }",
                "rule-sets: [{ tag: a, path: a.yaml }]\nroute: { final: direct, rules: [{ match: { rule-set: a }, action: { type: route, outbound: direct } }] }",
            ),
        );
        dir.write(
            "a.yaml",
            "rule-set-version: 1\nentries:\n  domain: a.test\n",
        );
        let json = dir.settings(&mut err);
        assert!(err.is_null());
        take(json);

        let dir = Dir::new(
            "url",
            &CONFIG.replace(
                "route: { final: direct }",
                "rule-sets: [{ tag: r, url: 'https://lists.test/r.yaml' }]\nroute: { final: direct }",
            ),
        );
        // 还没下载：准备不联网，直接报"还没下载"
        assert!(dir.settings(&mut err).is_null());
        assert!(take(err).contains("还没下载"));
        // 这一轮启动已经取消：拿到缓存的锁后不再读、不再改
        let cancel = scepter_cancel_new();
        unsafe { scepter_cancel_fire(cancel) };
        assert!(unsafe { scepter_prepare(dir.inputs(), cancel, &mut err) }.is_null());
        assert!(take(err).contains("已取消"));
        // 状态：一份，没有版本
        let inputs = dir.inputs();
        let json = unsafe { scepter_resources(inputs, &mut err) };
        let status: serde_json::Value = serde_json::from_str(&take(json)).unwrap();
        assert_eq!(status[0]["tag"], "r");
        assert_eq!(status[0]["current"], serde_json::Value::Null);
        // 先触发的取消：更新不会去下载，逐份报"已取消"
        let json = unsafe { scepter_update_resources(inputs, ptr::null(), 0, cancel, &mut err) };
        let report: serde_json::Value = serde_json::from_str(&take(json)).unwrap();
        assert_eq!(report["ready"], false);
        assert_eq!(report["missing"][0], "r");
        assert_eq!(report["items"][0]["error"], "已取消");
        unsafe {
            scepter_cancel_free(cancel);
            scepter_inputs_free(inputs);
        }
    }

    const GROUPS: &str = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds:
  - { tag: direct, type: direct }
groups:
  - { tag: proxy, type: selector, members: [auto, direct] }
  - { tag: auto, type: url-test, members: [direct], ui: { hidden: true } }
route: { final: proxy }";

    /// 离线预览和预选：写进文件的下次读得到；坏了当作没有并说明；配置换了不写；许可成对进出。
    #[test]
    fn preview_and_preselect() {
        extern "C" fn enter(ctx: *mut c_void) -> bool {
            let state = unsafe { &*(ctx as *const Mutex<(i32, i32, bool)>) };
            let mut state = state.lock().unwrap();
            state.0 += i32::from(state.2);
            state.2
        }
        extern "C" fn leave(ctx: *mut c_void) {
            let state = unsafe { &*(ctx as *const Mutex<(i32, i32, bool)>) };
            state.lock().unwrap().1 += 1;
        }
        let state = Mutex::new((0, 0, true));
        let gate = LockGate {
            ctx: &state as *const _ as *mut c_void,
            enter: Some(enter),
            leave: Some(leave),
        };
        let preview = |dir: &Dir| {
            let inputs = dir.inputs();
            let mut err = ptr::dangling_mut::<c_char>();
            let json = unsafe { scepter_preview(inputs, &mut err) };
            assert!(err.is_null(), "成功时清空 err");
            unsafe { scepter_inputs_free(inputs) };
            serde_json::from_str::<serde_json::Value>(&take(json)).unwrap()
        };
        let dir = Dir::new("preview", GROUPS);
        let mut err = ptr::null_mut();
        let direct = serde_json::json!({ "tag": "direct", "type": "direct" });
        let auto = serde_json::json!({
            "tag": "auto", "type": "url-test", "members": [direct], "selected": null, "ui": { "hidden": true },
        });
        assert_eq!(preview(&dir)["groups"][0]["selected"], "auto");

        let inputs = dir.load(&gate, &mut err);
        let text = |s: &str| CString::new(s).unwrap();
        let (proxy, member, global) = (text("proxy"), text("direct"), text("global"));
        let result =
            unsafe { scepter_preselect(inputs, proxy.as_ptr(), member.as_ptr(), &gate, &mut err) };
        assert_eq!(result, 0);
        let result = unsafe { scepter_preselect_mode(inputs, global.as_ptr(), &gate, &mut err) };
        assert_eq!(result, 0);
        assert_eq!(*state.lock().unwrap(), (3, 3, true), "每次进去都出来了");
        // 按书写顺序：proxy 点名了写在后面的 auto，仍排在前面。成员不带 ui
        assert_eq!(
            preview(&dir),
            serde_json::json!({
                "groups": [{
                    "tag": "proxy", "type": "selector",
                    "members": [{ "tag": "auto", "type": "url-test" }, direct],
                    "selected": "direct",
                }, auto],
                "mode": { "mode": "global", "global": "proxy", "direct": "direct" },
                "problems": { "selections": null, "mode": null },
            })
        );
        // 不是 selector
        let auto = text("auto");
        let result =
            unsafe { scepter_preselect(inputs, auto.as_ptr(), member.as_ptr(), &gate, &mut err) };
        assert_eq!(result, -1);
        assert!(take(err).contains("selector"));
        // 后台时间用完了：不再取锁
        state.lock().unwrap().2 = false;
        let rule = text("rule");
        let result = unsafe { scepter_preselect_mode(inputs, rule.as_ptr(), &gate, &mut err) };
        assert_eq!(result, -1);
        assert!(take(err).contains("后台"));
        // 配置换了：不写
        let mut before = [0u8; 32];
        unsafe { scepter_inputs_digest(inputs, before.as_mut_ptr()) };
        assert_ne!(before, [0u8; 32]);
        dir.write("config.yaml", &format!("{GROUPS}\n"));
        let result =
            unsafe { scepter_preselect_mode(inputs, rule.as_ptr(), ptr::null(), &mut err) };
        assert_eq!(result, 1);
        assert_eq!(preview(&dir)["mode"]["mode"], "global");
        unsafe { scepter_inputs_free(inputs) };

        // 坏了的当作没有，说明原因
        dir.write("selections.json", "{\"proxy\": \"direct\"}");
        let json = preview(&dir);
        assert_eq!(json["groups"][0]["selected"], "auto");
        assert!(json["problems"]["selections"].is_string());

        // 没有配置文件：NULL，不是错误
        std::fs::remove_file(dir.0.join("config.yaml")).unwrap();
        err = ptr::dangling_mut();
        assert!(dir.load(ptr::null(), &mut err).is_null());
        assert!(err.is_null());
        dir.write(
            "config.yaml",
            &GROUPS.replace("[auto, direct]", "[auto, nowhere]"),
        );
        let inputs = dir.inputs();
        assert!(unsafe { scepter_preview(inputs, &mut err) }.is_null());
        assert!(take(err).contains("nowhere"));
        unsafe { scepter_inputs_free(inputs) };
        assert!(unsafe { scepter_preview(ptr::null(), ptr::null_mut()) }.is_null());
    }

    /// NULL 句柄报错而不是崩溃。
    #[cfg(target_vendor = "apple")]
    #[test]
    fn groups_api() {
        use super::instance::{scepter_groups, scepter_select};
        let mut err = ptr::null_mut();
        assert!(unsafe { scepter_groups(ptr::null(), &mut err) }.is_null());
        assert!(take(err).contains("NULL"));
        let (group, member) = (CString::new("proxy").unwrap(), CString::new("hk").unwrap());
        let result = unsafe {
            scepter_select(
                ptr::null(),
                group.as_ptr(),
                member.as_ptr(),
                ptr::null_mut(),
                &mut err,
            )
        };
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
}
