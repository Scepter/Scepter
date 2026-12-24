//! 日志：全局装一个 tracing subscriber，每条日志格式化好后放进进程里的日志缓冲（[`scepter_logs`] 读），
//! 不低于 App 要求的级别的再交给 App 设置的回调。

use std::cell::Cell;
use std::ffi::{c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};

use scepter::logs::{LogBuffer, LogLevel};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{EnvFilter, Registry, reload};

use super::{finish, guard, opt_str, to_cstring};

pub type LogFn = extern "C" fn(ctx: *mut c_void, level: i32, msg: *const c_char);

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
