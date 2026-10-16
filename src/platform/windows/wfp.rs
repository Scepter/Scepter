//! Windows 筛选平台（WFP，Windows 防火墙底下那一层）上的规则，做法和 sing-box 一样。
//!
//! - 总是：放行本程序在 TUN 上接受连接。system 栈的 TCP 监听在网卡地址上，
//!   Windows 防火墙默认会拦（或者弹窗问用户）。
//! - `strict-route`：网卡接不住的流量不让走。本程序自己的连接不受影响。
//!
//! 规则放在一个"动态会话"里：会话关掉（包括程序崩溃）时，Windows 自动删掉所有规则，不会留下来挡网络。
//! 放行规则是"硬放行"（清掉动作权限），别的子层（比如 Windows 防火墙）的拦截也盖不过它。

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16,
    FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_INTERFACE_INDEX, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmSubLayerAdd0,
};
use windows_sys::Win32::Networking::WinSock::IPPROTO_ICMPV6;
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, UuidCreate};
use windows_sys::core::GUID;

use super::super::has_family;
use super::{check, error};
use crate::config::TunConfig;

// 权重越大越先看。同一层里先命中的规则说了算
/// 放行本程序：strict 的拦截管不到它。
const WEIGHT_APP: u8 = 13;
/// 邻居发现（IPv6 的 ARP）：没有 IPv6 地址时也要放行，否则物理网卡上的 IPv6 也坏了。
const WEIGHT_NDP: u8 = 13;
/// 没有 IPv6 地址时拦下所有 IPv6。
const WEIGHT_BLOCK_V6: u8 = 12;
/// 走 TUN 的连接本来就该走。
const WEIGHT_TUN: u8 = 11;
/// 发往其他网卡 DNS 服务器的查询。
const WEIGHT_BLOCK_DNS: u8 = 10;
/// 接受连接用的单独一层，权重随便取。
const WEIGHT_ACCEPT: u8 = 15;

/// 邻居发现的 ICMPv6 类型：路由器请求、邻居请求、邻居通告。
const NDP_TYPES: [u16; 3] = [133, 135, 136];

/// 一个动态会话，drop 时关掉，里面的规则跟着删掉。
pub struct Session {
    engine: HANDLE,
}

// HANDLE 只是 WFP 引擎的句柄，在哪个线程关都行
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

impl Session {
    pub fn new(tun: u32, config: &TunConfig) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut engine = null_mut();
        check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) })
            .map_err(|e| io::Error::new(e.kind(), format!("打开 WFP 失败: {e}")))?;
        let session = Session { engine };
        let app = AppId::current()?;
        let sublayer = session.add_sublayer()?;
        let add = |layer, weight, action, conditions: &[FWPM_FILTER_CONDITION0]| {
            session.add_filter(sublayer, layer, weight, action, conditions)
        };

        let app_id = condition(FWPM_CONDITION_ALE_APP_ID, Value::Blob(&app.0));
        let on_tun = condition(FWPM_CONDITION_INTERFACE_INDEX, Value::U32(tun));
        for layer in [
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            add(layer, WEIGHT_ACCEPT, FWP_ACTION_PERMIT, &[app_id, on_tun])?;
        }

        if config.strict_route {
            for (v6, layer) in [
                (false, FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                (true, FWPM_LAYER_ALE_AUTH_CONNECT_V6),
            ] {
                add(layer, WEIGHT_APP, FWP_ACTION_PERMIT, &[app_id])?;
                if has_family(&config.address, v6) {
                    add(layer, WEIGHT_TUN, FWP_ACTION_PERMIT, &[on_tun])?;
                } else if v6 {
                    // 在 ICMP 的规则里，"本地端口"是类型
                    for kind in NDP_TYPES {
                        let icmp =
                            condition(FWPM_CONDITION_IP_PROTOCOL, Value::U8(IPPROTO_ICMPV6 as u8));
                        let kind = condition(FWPM_CONDITION_IP_LOCAL_PORT, Value::U16(kind));
                        add(layer, WEIGHT_NDP, FWP_ACTION_PERMIT, &[icmp, kind])?;
                    }
                    add(layer, WEIGHT_BLOCK_V6, FWP_ACTION_BLOCK, &[])?;
                }
                // Windows 同时问所有网卡的 DNS，用最先回来的答案；不拦的话查询会绕过 TUN
                if config.system_dns {
                    let dns = condition(FWPM_CONDITION_IP_REMOTE_PORT, Value::U16(53));
                    add(layer, WEIGHT_BLOCK_DNS, FWP_ACTION_BLOCK, &[dns])?;
                }
            }
        }
        Ok(session)
    }

    /// 自己的子层。权重最大，先于别的子层判断；硬放行之外，各子层的拦截照样生效。
    fn add_sublayer(&self) -> io::Result<GUID> {
        let mut key = GUID::default();
        check(unsafe { UuidCreate(&mut key) } as u32)?;
        let name = wide("spectra");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_ptr().cast_mut(),
                description: null_mut(),
            },
            weight: u16::MAX,
            ..Default::default()
        };
        check(unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, null_mut()) })?;
        Ok(key)
    }

    fn add_filter(
        &self,
        sublayer: GUID,
        layer: GUID,
        weight: u8,
        action: FWP_ACTION_TYPE,
        conditions: &[FWPM_FILTER_CONDITION0],
    ) -> io::Result<()> {
        let name = wide("spectra");
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_ptr().cast_mut(),
                description: null_mut(),
            },
            flags: if action == FWP_ACTION_PERMIT {
                FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
            } else {
                0
            },
            layerKey: layer,
            subLayerKey: sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_ptr().cast_mut(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        check(unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), null_mut()) })
            .map_err(|e| io::Error::new(e.kind(), format!("添加 WFP 规则失败: {e}")))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let code = unsafe { FwpmEngineClose0(self.engine) };
        if code != 0 {
            tracing::warn!("关闭 WFP 会话失败: {}", error(code));
        }
    }
}

/// 本程序的"应用 ID"（WFP 按它认程序）。
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn current() -> io::Result<Self> {
        let exe = wide(std::env::current_exe()?.as_os_str());
        let mut blob = null_mut();
        check(unsafe { FwpmGetAppIdFromFileName0(exe.as_ptr(), &mut blob) })?;
        Ok(AppId(blob))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast::<*mut c_void>()) };
    }
}

enum Value<'a> {
    U8(u8),
    U16(u16),
    U32(u32),
    Blob(&'a *mut FWP_BYTE_BLOB),
}

/// "`field` 等于 `value`"。条件里的指针指向 `value` 借来的数据，添加规则时要还活着。
fn condition(field: GUID, value: Value<'_>) -> FWPM_FILTER_CONDITION0 {
    let (r#type, value) = match value {
        Value::U8(v) => (FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: v }),
        Value::U16(v) => (FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: v }),
        Value::U32(v) => (FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: v }),
        Value::Blob(&v) => (FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: v }),
    };
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type,
            Anonymous: value,
        },
    }
}

/// 以 0 结尾的 UTF-16 字符串。
fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
