//! Apple 系统（iOS、macOS）托管模式用到的 utun：找出 Network Extension 打开的 utun 控制 socket、
//! 确认交来的 fd 是 utun、接过它收发包。
//!
//! utun 是内核控制 socket（`PF_SYSTEM`），对端地址是 `AF_SYSTEM` 的 `sockaddr_ctl`，
//! 控制 ID 是 `com.apple.net.utun_control` 的。这些结构和常量来自 sys/kern_control.h、sys/sys_domain.h、
//! net/if_utun.h，iOS 的 libc 没有导出，只在这里写一份。

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

const AF_SYS_CONTROL: u16 = 2;
const SYSPROTO_CONTROL: libc::c_int = 2;
const UTUN_OPT_IFNAME: libc::c_int = 2;
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03; // _IOWR('N', 3, struct ctl_info)
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";

#[repr(C)]
struct SockaddrCtl {
    len: u8,
    family: u8,
    sysaddr: u16,
    id: u32,
    unit: u32,
    reserved: [u32; 5],
}

#[repr(C)]
struct CtlInfo {
    id: u32,
    name: [u8; 96],
}

fn not_utun() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "不是 utun 的控制 socket")
}

/// `fd` 是内核控制 socket 时，返回对端的控制 ID；不是 socket、不是内核控制 socket 时返回错误。
fn peer_control_id(fd: RawFd) -> io::Result<u32> {
    // SAFETY: 全零是这个结构体的合法值
    let mut peer: SockaddrCtl = unsafe { std::mem::zeroed() };
    let mut len = size_of::<SockaddrCtl>() as libc::socklen_t;
    // SAFETY: peer 和 len 是有效的缓冲区，大小和 len 一致；fd 无效时 getpeername 只返回 EBADF
    if unsafe { libc::getpeername(fd, (&raw mut peer).cast(), &mut len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<SockaddrCtl>()
        || i32::from(peer.family) != libc::AF_SYSTEM
        || peer.sysaddr != AF_SYS_CONTROL
    {
        return Err(not_utun());
    }
    Ok(peer.id)
}

/// 在内核控制 socket `fd` 上查 utun 的控制 ID。
fn utun_control_id(fd: RawFd) -> io::Result<u32> {
    // SAFETY: 全零是这个结构体的合法值
    let mut info: CtlInfo = unsafe { std::mem::zeroed() };
    info.name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
    // SAFETY: info 是 ioctl 要的 struct ctl_info
    if unsafe { libc::ioctl(fd, CTLIOCGINFO, &raw mut info) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.id)
}

/// 找出 Network Extension 打开的 utun 控制 socket（NE 不直接给 fd，和 WireGuard、sing-box 一样扫一遍进程的 fd）。
/// 返回的 fd 仍归 NE，调用方不能关掉它。
///
/// 找到的不是正好一个时报错：多个 utun（比如进程里还有别的隧道）时猜错会把别人的包收走。
pub fn find_utun() -> io::Result<RawFd> {
    // SAFETY: 没有参数，只读进程的限制
    let limit = unsafe { libc::getdtablesize() }.max(1025);
    let mut utun_id = None;
    let mut peers = Vec::new();
    for fd in 0..limit {
        let Ok(id) = peer_control_id(fd) else {
            continue;
        };
        peers.push((fd, id));
        // CTLIOCGINFO 在任何一个内核控制 socket 上都能查
        if utun_id.is_none() {
            utun_id = utun_control_id(fd).ok();
        }
    }
    if peers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("fd 0..{limit} 里没有内核控制 socket"),
        ));
    }
    let utun_id = utun_id.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "CTLIOCGINFO 查不到 com.apple.net.utun_control",
        )
    })?;
    let matches: Vec<RawFd> = peers
        .into_iter()
        .filter(|&(_, id)| id == utun_id)
        .map(|(fd, _)| fd)
        .collect();
    match matches[..] {
        [fd] => Ok(fd),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "utun 控制 socket 应该正好一个，实际 {} 个，fd {matches:?}",
                matches.len()
            ),
        )),
    }
}

/// 确认 `fd` 是 utun 的控制 socket，返回它的网卡名和序号。
///
/// 和 WireGuard 的做法一样比对控制 ID。只读网卡名不够：IPsec 的控制 socket 也能读出网卡名。
pub fn utun_interface(fd: BorrowedFd<'_>) -> io::Result<(String, u32)> {
    let raw = fd.as_raw_fd();
    if peer_control_id(raw)? != utun_control_id(raw)? {
        return Err(not_utun());
    }

    let mut name = [0u8; libc::IFNAMSIZ];
    let mut len = name.len() as libc::socklen_t;
    // SAFETY: name 和 len 都是有效的缓冲区
    let r = unsafe {
        libc::getsockopt(
            raw,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "网卡名没有结尾"))?;
    // SAFETY: name 是 NUL 结尾的字符串
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((name.to_string_lossy().into_owned(), index))
}

/// 托管模式：接过 App 打开的网卡（Network Extension 的 utun fd）。
/// fd 仍归调用方，这里复制一份，返回的网卡 drop 时只关掉副本。
/// 副本和原来的 fd 共用同一个收包队列，所以调用方自己不能再从它收包。
/// 调用前要先用 [`utun_interface`] 确认它是 utun（tun-rs 的 `from_fd` 要求 fd 是 TUN 设备）。
pub fn adopt_tun(fd: BorrowedFd<'_>) -> io::Result<tun_rs::AsyncDevice> {
    use std::os::fd::IntoRawFd;
    // 用 F_DUPFD_CLOEXEC 复制：宿主启动子进程时不会把网卡带过去
    let copy = fd.try_clone_to_owned()?.into_raw_fd();
    // SAFETY: copy 是刚复制出来、只归我们的 fd；from_fd 失败时会关掉它
    unsafe { tun_rs::AsyncDevice::from_fd(copy) }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn plain_socket_is_not_utun() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = socket.as_fd();
        assert!(utun_interface(fd).is_err());
        // 没有 NE 时进程里没有 utun
        assert!(find_utun().is_err());
    }
}
