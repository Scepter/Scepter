//! trojan 协议的编解码（https://trojan-gfw.github.io/trojan/protocol）。
//!
//! 请求（客户端发出的第一段数据），之后就是透传的数据：
//!   hex(SHA224(password))(56) CRLF CMD(1) 地址 CRLF
//!   CMD=1 CONNECT，CMD=3 UDP ASSOCIATE；地址的格式和 socks5 一样（ATYP + 地址 + 端口）
//! 服务器不回复，验证失败时一般装成普通的 HTTPS 网站（回落），客户端看到的是连接被关掉或者乱码。
//!
//! UDP ASSOCIATE 之后，流上两个方向都是一个个 UDP 帧：
//!   地址 Length(2，大端) CRLF 数据
//! 地址是这个包发往（或者来自）哪里，所以一条连接能发往很多目标。

use std::io;

use sha2::{Digest, Sha224};

use super::socks5;
use crate::session::Address;

pub const CMD_CONNECT: u8 = 1;
pub const CMD_UDP_ASSOCIATE: u8 = 3;

/// 密码的 SHA224 写成十六进制的长度。
pub const KEY_LEN: usize = 56;

const CRLF: &[u8] = b"\r\n";

/// 请求头最长多少字节：key + CRLF + CMD + 最长的地址（域名 255 字节）+ CRLF。
pub const MAX_HEADER: usize = KEY_LEN + 2 + 1 + (1 + 1 + 255 + 2) + 2;

/// 由密码算出请求里的 key：SHA224 的小写十六进制。
pub fn key(password: &str) -> [u8; KEY_LEN] {
    let digest = Sha224::digest(password.as_bytes());
    let mut key = [0u8; KEY_LEN];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, byte) in digest.iter().enumerate() {
        key[2 * i] = HEX[usize::from(byte >> 4)];
        key[2 * i + 1] = HEX[usize::from(byte & 0xf)];
    }
    key
}

/// 把请求头追加到 `buf` 后面。出错时 `buf` 不变。
pub fn write_header(
    buf: &mut Vec<u8>,
    key: &[u8; KEY_LEN],
    cmd: u8,
    dst: &Address,
) -> io::Result<()> {
    let start = buf.len();
    buf.extend_from_slice(key);
    buf.extend_from_slice(CRLF);
    buf.push(cmd);
    if let Err(e) = socks5::write_addr(buf, dst) {
        buf.truncate(start);
        return Err(e);
    }
    buf.extend_from_slice(CRLF);
    Ok(())
}

/// UDP 帧头（`地址 Length CRLF`）最长多少字节。
pub const MAX_UDP_HEAD: usize = (1 + 1 + 255 + 2) + 2 + 2;

/// 把发往 `to`、长 `len` 的 UDP 帧的帧头追加到 `buf` 后面。数据超过 [`MAX_PAYLOAD`] 时报错，`buf` 不变。
pub fn write_udp_head(buf: &mut Vec<u8>, to: &Address, len: usize) -> io::Result<()> {
    let len = u16::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP 包太大，trojan 帧放不下"))?;
    let start = buf.len();
    if let Err(e) = socks5::write_addr(buf, to) {
        buf.truncate(start);
        return Err(e);
    }
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(CRLF);
    Ok(())
}

/// 把一个完整的 UDP 帧追加到 `buf` 后面。出错时 `buf` 不变。
#[cfg(test)]
pub fn write_udp(buf: &mut Vec<u8>, to: &Address, data: &[u8]) -> io::Result<()> {
    write_udp_head(buf, to, data.len())?;
    buf.extend_from_slice(data);
    Ok(())
}

/// 解析出的 UDP 帧头。
#[derive(Debug, PartialEq, Eq)]
pub struct UdpHead {
    /// 发送方（服务端发来的）或者目标（客户端发来的）。
    pub addr: Address,
    /// 帧头占几个字节，数据从这里开始。
    pub size: usize,
    /// 数据有多长。
    pub len: usize,
}

/// 从 `buf` 开头解析一个 UDP 帧头，每个帧只需要解析一次，之后按长度收数据。
/// 还不完整时返回 `Ok(Err(needed))`：至少要有多少字节才能再往下解析（含已有的）；
/// 格式错误返回错误（这条流没法再同步，只能关掉）。
pub fn decode_udp_head(buf: &[u8]) -> io::Result<Result<UdpHead, usize>> {
    // 地址：先确定地址有多长，不完整时不交给 decode_addr（它会报 UnexpectedEof）
    let addr_len = match buf.first() {
        None => return Ok(Err(1)),
        Some(1) => 1 + 4 + 2,
        Some(4) => 1 + 16 + 2,
        Some(3) => match buf.get(1) {
            None => return Ok(Err(2)),
            Some(&len) => 1 + 1 + usize::from(len) + 2,
        },
        Some(atyp) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("trojan UDP 帧的地址类型不对: {atyp}"),
            ));
        }
    };
    let head = addr_len + 2 + 2;
    if buf.len() < head {
        return Ok(Err(head));
    }
    if &buf[addr_len + 2..head] != CRLF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan UDP 帧缺少 CRLF",
        ));
    }
    let (addr, _) = socks5::decode_addr(&buf[..addr_len])?;
    let len = usize::from(u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]));
    Ok(Ok(UdpHead {
        addr,
        size: head,
        len,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_sha224_hex() {
        // echo -n password | sha224sum
        assert_eq!(
            &key("password"),
            b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
    }

    #[test]
    fn header() {
        let mut buf = Vec::new();
        let dst = Address::parse("example.com:443").unwrap();
        write_header(&mut buf, &key("p"), CMD_CONNECT, &dst).unwrap();
        assert_eq!(&buf[KEY_LEN..KEY_LEN + 3], b"\r\n\x01");
        assert_eq!(&buf[KEY_LEN + 3..], b"\x03\x0bexample.com\x01\xbb\r\n");
        assert!(buf.len() <= MAX_HEADER);
    }

    #[test]
    fn udp_frames() {
        let to = Address::parse("1.2.3.4:53").unwrap();
        let mut buf = Vec::new();
        write_udp(&mut buf, &to, b"hello").unwrap();
        let first = buf.len();
        let domain = Address::parse("a.com:80").unwrap();
        write_udp(&mut buf, &domain, b"").unwrap();

        // 逐字节喂进去：不完整时给出至少要多长，帧头够了才解析出来
        let head_len = 1 + 4 + 2 + 2 + 2;
        for n in 0..head_len {
            let needed = decode_udp_head(&buf[..n]).unwrap().unwrap_err();
            assert!(needed > n && needed <= head_len, "{n}: {needed}");
        }
        let head = decode_udp_head(&buf).unwrap().unwrap();
        assert_eq!(head.addr, to);
        assert_eq!((head.size, head.len), (head_len, 5));
        assert_eq!(&buf[head.size..head.size + head.len], b"hello");
        assert_eq!(head.size + head.len, first);

        let head = decode_udp_head(&buf[first..]).unwrap().unwrap();
        assert_eq!(head.addr, domain);
        assert_eq!(head.len, 0);
        assert_eq!(first + head.size, buf.len());

        // 格式错误
        let mut bad = buf.clone();
        bad[0] = 2;
        assert!(decode_udp_head(&bad).is_err());
        let mut bad = buf.clone();
        bad[1 + 4 + 2 + 2] = b'x';
        assert!(decode_udp_head(&bad).is_err());
        // 空域名、太长的域名写不出去，缓冲不变
        let before = buf.len();
        assert!(write_udp(&mut buf, &Address::Domain(String::new(), 1), b"x").is_err());
        assert!(
            write_header(
                &mut buf,
                &key("p"),
                CMD_CONNECT,
                &Address::Domain("a".repeat(256), 1)
            )
            .is_err()
        );
        assert_eq!(buf.len(), before);

        // 太大的包写不进去，缓冲不变
        let before = buf.len();
        assert!(write_udp(&mut buf, &to, &vec![0; usize::from(u16::MAX) + 1]).is_err());
        assert_eq!(buf.len(), before);
    }
}
