//! scepter 内核的 C 接口，给 iOS / macOS 的 Network Extension 用。接口说明和约定见 `include/scepter.h`。
//!
//! 内核本身不初始化日志、不建运行时（见 scepter 的 lib.rs），这两件事在这一层做：
//! - 日志：全局装一个 tracing subscriber，见 [`logs`]。
//! - 运行时：每个实例一个 tokio 多线程运行时（2 个工作线程，NE 的内存很紧），停止时一起销毁。

/// 托管模式只支持 Apple 系统（见 `Instance::start_hosted`）。
#[cfg(target_vendor = "apple")]
mod instance;
mod logs;

use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, anyhow};
use ipnet::IpNet;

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
mod tests;
