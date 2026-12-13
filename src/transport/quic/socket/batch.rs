//! macOS 的已连接 UDP socket。系统支持时一次发多段，只返回确实交出去的段数。

use std::io;
use std::os::fd::AsRawFd;
use std::sync::LazyLock;

use tokio::net::UdpSocket;

pub(super) const MAX: usize = 8;

// Darwin 的 msghdr_x 比 msghdr 多一个数据长度。
#[repr(C)]
struct Message {
    header: libc::msghdr,
    len: usize,
}

type SendMany =
    unsafe extern "C" fn(libc::c_int, *const Message, libc::c_uint, libc::c_int) -> isize;

static SEND: LazyLock<Option<SendMany>> = LazyLock::new(|| {
    // SAFETY: 只查系统的 sendmsg_x，函数签名和 msghdr_x 与系统一致。
    unsafe {
        let ptr = libc::dlsym(libc::RTLD_DEFAULT, c"sendmsg_x".as_ptr());
        (!ptr.is_null()).then(|| std::mem::transmute::<*mut libc::c_void, SendMany>(ptr))
    }
});

pub(super) fn available() -> bool {
    SEND.is_some()
}

pub(super) fn send(socket: &UdpSocket, data: &[u8], segment: usize) -> io::Result<usize> {
    let call = SEND.ok_or(io::ErrorKind::Unsupported)?;
    // SAFETY: 全零是空描述符，地址由已连接的 socket 决定。
    let mut messages: [Message; MAX] = unsafe { std::mem::zeroed() };
    let mut iovs: [libc::iovec; MAX] = unsafe { std::mem::zeroed() };
    let mut count = 0;
    for (i, slice) in data.chunks(segment).take(MAX).enumerate() {
        iovs[i].iov_base = slice.as_ptr().cast_mut().cast();
        iovs[i].iov_len = slice.len();
        messages[i].header.msg_iov = &mut iovs[i];
        messages[i].header.msg_iovlen = 1;
        messages[i].len = slice.len();
        count += 1;
    }
    // SAFETY: 每条消息一个 iovec，指向调用期间有效的只读切片。系统不保留指针。
    let sent = unsafe { call(socket.as_raw_fd(), messages.as_ptr(), count, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent > count as isize {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(sent as usize)
}
