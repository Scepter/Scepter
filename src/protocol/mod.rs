//! 协议编解码。入站和出站共用，不关心连接从哪来、到哪去。

pub mod h3;
pub mod hysteria2;
pub mod socks5;
pub mod trojan;
pub mod vless;

use std::io;

use crate::session::Address;

/// 流上带地址的 UDP 帧怎么编解码。流的收发在 outbound/framed.rs，各协议共用。
pub struct UdpFraming {
    /// 把发往 `to`、长 `len` 的帧的帧头追加到 `buf` 后面。放不下时报错，`buf` 不变。
    pub write_head: fn(buf: &mut Vec<u8>, to: &Address, len: usize) -> io::Result<()>,
    /// 从 `buf` 开头解析一个帧头，每个帧只需要解析一次，之后按长度收数据。
    /// 还不完整时返回 `Ok(Err(needed))`：至少要有多少字节才能再往下解析（含已有的）；
    /// 返回错误时这条流不能再用（格式不对，或者对方结束了通道）。
    pub decode_head: fn(buf: &[u8]) -> io::Result<Result<UdpHead, usize>>,
}

/// 解析出的 UDP 帧头。
#[derive(Debug, PartialEq, Eq)]
pub struct UdpHead {
    pub from: UdpFrom,
    /// 帧头占几个字节，数据从这里开始。
    pub size: usize,
    /// 数据有多长。
    pub len: usize,
}

/// 帧里的包是谁发来的。
#[derive(Debug, PartialEq, Eq)]
pub enum UdpFrom {
    Addr(Address),
    /// 帧里没写：是建通道时的那个目标。
    First,
    /// 这个帧不是包（保活），连同数据一起跳过。
    NotPacket,
}
