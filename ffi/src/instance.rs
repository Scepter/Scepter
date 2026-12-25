//! 运行中的实例：启动、收发包、查看和控制、停止。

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
pub type ReloadFn =
    extern "C" fn(ctx: *mut c_void, status: i32, digest: *const u8, msg: *const c_char);
pub type TunWriteFn = extern "C" fn(ctx: *mut c_void, packets: *const Packet, count: usize) -> bool;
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
            let requested = !matches!(stopped.try_recv(), Err(oneshot::error::TryRecvError::Empty));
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

/// 网络路径有更新，见 include/scepter.h 和 [`scepter::Control::path_updated`]。
///
/// # Safety
/// 同 [`scepter_groups`]。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_path_updated(instance: *const Instance, index: u32) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: 调用方保证
        if let Some(instance) = unsafe { instance.as_ref() } {
            instance.control.path_updated(index);
        }
    }));
}

/// 配置里有没有 `ssid` 条件，见 include/scepter.h 和 [`scepter::Control::uses_ssid`]。
///
/// # Safety
/// 同 [`scepter_groups`]。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_uses_ssid(instance: *const Instance) -> bool {
    // SAFETY: 调用方保证
    unsafe { instance.as_ref() }.is_some_and(|i| i.control.uses_ssid())
}

/// 现在的 Wi-Fi 叫什么，见 include/scepter.h 和 [`scepter::Control::set_ssid`]。
///
/// # Safety
/// 同 [`scepter_groups`]；`ssid` 是 NULL，或者以 NUL 结尾的字符串。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_set_ssid(instance: *const Instance, ssid: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: 调用方保证
        let Some(instance) = (unsafe { instance.as_ref() }) else {
            return;
        };
        // SAFETY: 不是 NULL 时调用方保证以 NUL 结尾。不是 UTF-8 的名字写不进配置，当作不知道
        let ssid = (!ssid.is_null())
            .then(|| unsafe { std::ffi::CStr::from_ptr(ssid) })
            .and_then(|s| s.to_str().ok());
        instance.control.set_ssid(ssid);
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

/// 远程规则集现在的状态，格式同 [`scepter_inputs_rule_sets`](crate::scepter_inputs_rule_sets)。只读内存。
///
/// # Safety
/// 同 [`scepter_groups`]。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_rule_sets(
    instance: *const Instance,
    err: *mut *mut c_char,
) -> *mut c_char {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
        crate::rule_sets_json(&instance.control.rule_sets())
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(ptr::null_mut())
}

/// 更新一份远程规则集，`tag` 是 NULL 时更新全部。受理返回 0，不等做完；没有这一份返回 -1。
///
/// # Safety
/// 同 [`scepter_groups`]；`tag` 为 NULL 或指向 NUL 结尾的字符串。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_update_rule_sets(
    instance: *const Instance,
    tag: *const c_char,
    err: *mut *mut c_char,
) -> i32 {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
        // SAFETY: 调用方保证
        instance
            .control
            .update_rule_sets(unsafe { opt_str(tag) }?)?;
        Ok(0)
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(-1)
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

/// 立即测一个分组（按它的测试条件，selector 用默认的），`member` 不是 NULL 时只测这一个直接成员。放进队列就返回 0，之后 `done` 正好调一次；
/// 失败返回 -1，`done` 不调。见头文件。
///
/// # Safety
/// 同 [`scepter_groups`]；`group` 指向 NUL 结尾的字符串，`member` 也是，或者是 NULL；`ctx` 由调用方保证在 `done` 调用之前可用。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_probe(
    instance: *const Instance,
    group: *const c_char,
    member: *const c_char,
    done: Option<ProbeFn>,
    ctx: *mut c_void,
    err: *mut *mut c_char,
) -> i32 {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
        // SAFETY: 调用方保证
        let group = unsafe { opt_str(group) }?.context("group 是 NULL")?;
        // SAFETY: 调用方保证
        let member = unsafe { opt_str(member) }?;
        let done = done.context("done 是 NULL")?;
        let ctx = ctx as usize;
        instance.control.probe(group, member, move |ok| {
            done(ctx as *mut c_void, i32::from(ok))
        })?;
        Ok(0)
    });
    // SAFETY: 调用方保证
    unsafe { finish(result, err) }.unwrap_or(-1)
}

/// `scepter_reload_status`。
const RELOADED: i32 = 0;
const RELOAD_RESTART: i32 = 1;
const RELOAD_FAILED: i32 = 2;

/// 重载的完成通知：正好调一次。没调就被丢掉（运行时关了）时报失败。
struct ReloadDone(Option<(ReloadFn, usize)>);

impl ReloadDone {
    fn finish(mut self, result: anyhow::Result<scepter::Reloaded>) {
        match result {
            Ok(done) => self.call(RELOADED, done.digest.as_ref(), None),
            Err(e) => {
                let status = match e.is::<scepter::RestartRequired>() {
                    true => RELOAD_RESTART,
                    false => RELOAD_FAILED,
                };
                self.call(status, None, Some(&format!("{e:#}")));
            }
        }
    }

    fn call(&mut self, status: i32, digest: Option<&[u8; 32]>, msg: Option<&str>) {
        if let Some((done, ctx)) = self.0.take() {
            let msg = msg.map(|m| to_cstring(m.as_bytes().to_vec()));
            done(
                ctx as *mut c_void,
                status,
                digest.map_or(ptr::null(), |d| d.as_ptr()),
                msg.as_ref().map_or(ptr::null(), |m| m.as_ptr()),
            );
        }
    }
}

impl Drop for ReloadDone {
    fn drop(&mut self) {
        self.call(RELOAD_FAILED, None, Some("内核已经停止"));
    }
}

/// 重载配置，见头文件。受理返回 0，之后 `done` 正好调一次；失败返回 -1，`done` 不调。
///
/// # Safety
/// 同 [`scepter_groups`]；`ctx` 由调用方保证在 `done` 调用之前可用。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scepter_reload(
    instance: *const Instance,
    done: Option<ReloadFn>,
    ctx: *mut c_void,
    err: *mut *mut c_char,
) -> i32 {
    let result = guard(|| {
        // SAFETY: 调用方保证
        let instance = unsafe { instance.as_ref() }.context("instance 是 NULL")?;
        let done = ReloadDone(Some((done.context("done 是 NULL")?, ctx as usize)));
        let control = instance.control.clone();
        instance
            .runtime
            .spawn(async move { done.finish(control.reload().await) });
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
mod tests;
