//! socks5 协议里入站和出站共用的部分：地址的编码和解码。
//!
//! 地址格式：ATYP(1 字节) + 地址 + 端口(2 字节，大端)
//!   ATYP=1  IPv4，4 字节
//!   ATYP=3  域名，1 字节长度 + 域名
//!   ATYP=4  IPv6，16 字节

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::session::Address;

pub const VERSION: u8 = 5;

pub const CMD_CONNECT: u8 = 1;
pub const CMD_UDP_ASSOCIATE: u8 = 3;

pub const METHOD_NO_AUTH: u8 = 0;
pub const METHOD_PASSWORD: u8 = 2;
pub const METHOD_NONE_ACCEPTABLE: u8 = 0xff;

/// 用户名密码认证（RFC 1929）子协商的版本号，不是 socks 的版本号。
pub const PASSWORD_VERSION: u8 = 1;

pub const REPLY_SUCCEEDED: u8 = 0;
pub const REPLY_GENERAL_FAILURE: u8 = 1;
pub const REPLY_COMMAND_NOT_SUPPORTED: u8 = 7;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// 从流里读一个地址。先按 ATYP 读出整个地址，再交给 [`decode_addr`]，和 UDP 包头共用一份解析。
pub async fn read_addr<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Address> {
    let mut buf = [0u8; 1 + 1 + 255 + 2];
    // ATYP 加上地址的第一个字节（域名是长度）
    r.read_exact(&mut buf[..2]).await?;
    let len = match buf[0] {
        ATYP_IPV4 => 1 + 4 + 2,
        ATYP_IPV6 => 1 + 16 + 2,
        ATYP_DOMAIN => 1 + 1 + usize::from(buf[1]) + 2,
        // 未知类型由 decode_addr 报错
        _ => 2,
    };
    r.read_exact(&mut buf[2..len]).await?;
    Ok(decode_addr(&buf[..len])?.0)
}

/// 从 `buf` 开头解析一个地址，返回地址和它占的字节数。
pub fn decode_addr(buf: &[u8]) -> io::Result<(Address, usize)> {
    let short = || io::Error::new(io::ErrorKind::UnexpectedEof, "地址不完整");
    let port = |rest: &[u8]| {
        rest.first_chunk::<2>()
            .map(|p| u16::from_be_bytes(*p))
            .ok_or_else(short)
    };
    let (&atyp, rest) = buf.split_first().ok_or_else(short)?;
    match atyp {
        ATYP_IPV4 => {
            let (ip, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
            let addr = Address::from_ip(Ipv4Addr::from(*ip).into(), port(rest)?);
            Ok((addr, 1 + 4 + 2))
        }
        ATYP_IPV6 => {
            let (ip, rest) = rest.split_first_chunk::<16>().ok_or_else(short)?;
            let addr = Address::from_ip(Ipv6Addr::from(*ip).into(), port(rest)?);
            Ok((addr, 1 + 16 + 2))
        }
        ATYP_DOMAIN => {
            let (&len, rest) = rest.split_first().ok_or_else(short)?;
            if len == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "域名为空"));
            }
            let len = usize::from(len);
            let domain = rest.get(..len).ok_or_else(short)?;
            let domain = std::str::from_utf8(domain)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "域名不是合法的 UTF-8"))?;
            let addr = Address::from_host(domain.to_owned(), port(&rest[len..])?);
            Ok((addr, 1 + 1 + len + 2))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("未知的地址类型 {atyp}"),
        )),
    }
}

pub fn write_addr(buf: &mut Vec<u8>, addr: &Address) -> io::Result<()> {
    match addr {
        Address::Ip(SocketAddr::V4(a)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&a.ip().octets());
        }
        Address::Ip(SocketAddr::V6(a)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&a.ip().octets());
        }
        Address::Domain(domain, _) => {
            let len = u8::try_from(domain.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "域名超过 255 字节"))?;
            buf.push(ATYP_DOMAIN);
            buf.push(len);
            buf.extend_from_slice(domain.as_bytes());
        }
    }
    buf.extend_from_slice(&addr.port().to_be_bytes());
    Ok(())
}

/// UDP 报文头（RFC 1928 第 7 节）：RSV(2) FRAG(1) + 地址，后面是数据。
/// 返回地址和数据开始的位置。分片的包（FRAG != 0）几乎没有实现支持，当作错误。
pub fn decode_udp(packet: &[u8]) -> io::Result<(Address, usize)> {
    let Some((head, rest)) = packet.split_first_chunk::<3>() else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "UDP 报文太短"));
    };
    if head[..2] != [0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP 报文头的保留字段不为 0",
        ));
    }
    if head[2] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "不支持分片的 UDP 报文",
        ));
    }
    let (addr, len) = decode_addr(rest)?;
    Ok((addr, 3 + len))
}

/// 给数据加上 UDP 报文头。
pub fn encode_udp(addr: &Address, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(3 + 1 + 255 + 2 + data.len());
    buf.extend_from_slice(&[0, 0, 0]);
    write_addr(&mut buf, addr)?;
    buf.extend_from_slice(data);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_header() {
        let addr = Address::parse("example.com:53").unwrap();
        let packet = encode_udp(&addr, b"hello").unwrap();
        let (decoded, start) = decode_udp(&packet).unwrap();
        assert_eq!(decoded.to_string(), "example.com:53");
        assert_eq!(&packet[start..], b"hello");
        // 分片的包
        let mut fragmented = packet.clone();
        fragmented[2] = 1;
        assert!(decode_udp(&fragmented).is_err());
        let mut reserved = packet.clone();
        reserved[0] = 1;
        assert!(decode_udp(&reserved).is_err());
        assert!(decode_udp(&[0, 0]).is_err());
        // 地址被截断：域名不完整、端口不完整
        assert!(decode_udp(&packet[..8]).is_err());
        assert!(decode_udp(&packet[..3 + 1 + 1 + 11 + 1]).is_err());
    }
}
