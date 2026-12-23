//! vless 协议的编解码，见 docs/design/vless.md。
//!
//! 请求（客户端发出的第一段数据）：
//!   版本 0(1) UUID(16) 附加信息长度(1) 附加信息 命令(1) [端口(2，大端) ATYP(1) 地址]
//!   命令 1 是 TCP，3 是 mux（没有后面的地址）。附加信息是 protobuf，只用第一个字段：flow。
//! 应答（服务端发出的第一段数据）：版本 0(1) 附加信息长度(1) 附加信息。之后两个方向都是透传的数据。
//!
//! 地址和 socks5 的不同：端口在前，ATYP 是 1 IPv4、2 域名（1 字节长度 + 域名）、3 IPv6。
//!
//! UDP（XUDP）是 mux 流上的一个会话，两个方向都是一个个帧：
//!   元数据长度(2) 会话(2) 状态(1) 选项(1) [网络(1) 地址] [数据长度(2) 数据]
//! 元数据长度不含它自己和数据。选项的位 0 表示有数据，位 1 表示出错。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{UdpFraming, UdpFrom, UdpHead};
use crate::session::Address;

pub const FLOW_VISION: &str = "xtls-rprx-vision";

const VERSION: u8 = 0;
const CMD_TCP: u8 = 1;
const CMD_MUX: u8 = 3;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 2;
const ATYP_IPV6: u8 = 3;

const STATUS_NEW: u8 = 1;
const STATUS_KEEP: u8 = 2;
const STATUS_END: u8 = 3;
const STATUS_KEEP_ALIVE: u8 = 4;
const OPTION_DATA: u8 = 1;
const OPTION_ERROR: u8 = 2;
const NETWORK_UDP: u8 = 2;

/// 发出的 UDP 包最多多少字节。协议的长度字段放得下 65535，但有的服务端收到更大的会断开整个通道，
/// 丢掉一个包比断开所有 flow 好。
pub const MAX_UDP: usize = 8192;

pub type Uuid = [u8; 16];

/// 标准写法的 UUID：32 个十六进制数字，连字符要么都有、在标准的位置上，要么都没有。
pub fn parse_uuid(text: &str) -> Option<Uuid> {
    let dashed = text.len() == 36;
    if !dashed && text.len() != 32 {
        return None;
    }
    let mut value: u128 = 0;
    for (i, c) in text.bytes().enumerate() {
        if dashed && matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return None;
            }
            continue;
        }
        value = value << 4 | u128::from(char::from(c).to_digit(16)?);
    }
    Some(value.to_be_bytes())
}

/// 连到 `dst` 的 TCP 请求。
pub fn tcp_request(uuid: &Uuid, flow: Option<&str>, dst: &Address) -> io::Result<Vec<u8>> {
    let mut buf = request(uuid, flow, CMD_TCP);
    write_addr(&mut buf, dst)?;
    Ok(buf)
}

/// 开一个 UDP 通道的请求，不含 [`udp_open`]。
pub fn udp_request(uuid: &Uuid, flow: Option<&str>) -> Vec<u8> {
    request(uuid, flow, CMD_MUX)
}

fn request(uuid: &Uuid, flow: Option<&str>, cmd: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.push(VERSION);
    buf.extend_from_slice(uuid);
    match flow {
        None => buf.push(0),
        Some(flow) => {
            // protobuf：字段 1，类型 2（长度 + 内容）。flow 是我们自己的短常量，长度都是一个字节
            let len = flow.len() as u8;
            buf.extend_from_slice(&[len + 2, 1 << 3 | 2, len]);
            buf.extend_from_slice(flow.as_bytes());
        }
    }
    buf.push(cmd);
    buf
}

/// 应答头的前两个字节，返回后面还有多少字节的附加信息要跳过。
pub fn decode_reply(head: [u8; 2]) -> io::Result<usize> {
    if head[0] != VERSION {
        return Err(invalid(format!("vless 应答的版本不对: {}", head[0])));
    }
    Ok(usize::from(head[1]))
}

/// UDP 通道的第一个帧：New，不带数据。之后的包都是 Keep 帧（[`UDP`]），发送端就不用记是不是第一个包。
/// 要紧跟在请求后面一起发：有的服务端只看和请求一起收到的部分，认不出 UDP 会话就拒绝。
pub fn udp_open(first: &Address) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32);
    write_meta(&mut buf, STATUS_NEW, 0, first)?;
    Ok(buf)
}

pub static UDP: UdpFraming = UdpFraming {
    write_head: write_udp_head,
    decode_head: decode_udp_head,
};

fn write_udp_head(buf: &mut Vec<u8>, to: &Address, len: usize) -> io::Result<()> {
    if len > MAX_UDP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP 包太大，vless 最多 8192 字节",
        ));
    }
    write_meta(buf, STATUS_KEEP, OPTION_DATA, to)?;
    buf.extend_from_slice(&(len as u16).to_be_bytes());
    Ok(())
}

/// 元数据，会话总是 0。出错时 `buf` 不变。
fn write_meta(buf: &mut Vec<u8>, status: u8, option: u8, addr: &Address) -> io::Result<()> {
    let start = buf.len();
    buf.extend_from_slice(&[0, 0, 0, 0, status, option, NETWORK_UDP]);
    if let Err(e) = write_addr(buf, addr) {
        buf.truncate(start);
        return Err(e);
    }
    let len = (buf.len() - start - 2) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

/// 最长的元数据：会话、状态、选项、网络、最长的地址，再留出对方可能附带的别的字段。
/// 正常的服务端不会超过它，更长的当成流已经错位。
const MAX_META: usize = 1024;

fn decode_udp_head(buf: &[u8]) -> io::Result<Result<UdpHead, usize>> {
    let Some(meta) = buf.first_chunk::<2>() else {
        return Ok(Err(2));
    };
    let meta = usize::from(u16::from_be_bytes(*meta));
    if !(4..=MAX_META).contains(&meta) {
        return Err(invalid(format!("vless UDP 帧的元数据长度不对: {meta}")));
    }
    let end = 2 + meta;
    if buf.len() < end {
        return Ok(Err(end));
    }
    let (status, option, rest) = (buf[4], buf[5], &buf[6..end]);
    if status == STATUS_END || option & OPTION_ERROR != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "服务器结束了 UDP 通道",
        ));
    }
    let from = match status {
        STATUS_KEEP_ALIVE => UdpFrom::NotPacket,
        STATUS_KEEP if option & OPTION_DATA == 0 => UdpFrom::NotPacket,
        STATUS_KEEP => match rest.split_first() {
            None => UdpFrom::First,
            Some((&NETWORK_UDP, addr)) => UdpFrom::Addr(decode_addr(addr)?),
            Some((network, _)) => {
                return Err(invalid(format!("vless UDP 帧的网络类型不对: {network}")));
            }
        },
        _ => return Err(invalid(format!("vless UDP 帧的状态不对: {status}"))),
    };
    if option & OPTION_DATA == 0 {
        return Ok(Ok(UdpHead {
            from,
            size: end,
            len: 0,
        }));
    }
    let Some(len) = buf[end..].first_chunk::<2>() else {
        return Ok(Err(end + 2));
    };
    Ok(Ok(UdpHead {
        from,
        size: end + 2,
        len: usize::from(u16::from_be_bytes(*len)),
    }))
}

/// 出错时 `buf` 不变。
fn write_addr(buf: &mut Vec<u8>, addr: &Address) -> io::Result<()> {
    let port = addr.port().to_be_bytes();
    match addr {
        Address::Ip(SocketAddr::V4(a)) => {
            buf.extend_from_slice(&port);
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&a.ip().octets());
        }
        Address::Ip(SocketAddr::V6(a)) => {
            buf.extend_from_slice(&port);
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&a.ip().octets());
        }
        Address::Domain(domain, _) => {
            let len = u8::try_from(domain.len()).ok().filter(|&n| n > 0);
            let len = len.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "域名要在 1 到 255 字节之间")
            })?;
            buf.extend_from_slice(&port);
            buf.extend_from_slice(&[ATYP_DOMAIN, len]);
            buf.extend_from_slice(domain.as_bytes());
        }
    }
    Ok(())
}

/// `buf` 开头的地址，后面多出来的不管。
fn decode_addr(buf: &[u8]) -> io::Result<Address> {
    let short = || invalid("vless 的地址不完整".to_owned());
    let (port, rest) = buf.split_first_chunk::<2>().ok_or_else(short)?;
    let port = u16::from_be_bytes(*port);
    let (&atyp, rest) = rest.split_first().ok_or_else(short)?;
    let ip: IpAddr = match atyp {
        ATYP_IPV4 => Ipv4Addr::from(*rest.first_chunk::<4>().ok_or_else(short)?).into(),
        ATYP_IPV6 => Ipv6Addr::from(*rest.first_chunk::<16>().ok_or_else(short)?).into(),
        ATYP_DOMAIN => {
            let (&len, rest) = rest.split_first().ok_or_else(short)?;
            let domain = rest.get(..usize::from(len)).ok_or_else(short)?;
            return match std::str::from_utf8(domain) {
                Ok(domain) if !domain.is_empty() => Ok(Address::from_host(domain, port)),
                _ => Err(invalid("vless 地址里的域名不合法".to_owned())),
            };
        }
        _ => return Err(invalid(format!("vless 的地址类型不对: {atyp}"))),
    };
    Ok(Address::from_ip(ip, port))
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: Uuid = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0,
    ];

    fn addr(s: &str) -> Address {
        Address::parse(s).unwrap()
    }

    #[test]
    fn uuid() {
        for ok in [
            "11223344-5566-7788-99aa-bbccddeeff00",
            "11223344-5566-7788-99AA-BBCCDDEEFF00",
            "112233445566778899aabbccddeeff00",
        ] {
            assert_eq!(parse_uuid(ok), Some(UUID), "{ok}");
        }
        for bad in [
            "",
            "password",
            "11223344-5566-7788-99aa-bbccddeeff0",
            "11223344-5566-7788-99aa-bbccddeeff0g",
            "112233445-566-7788-99aa-bbccddeeff00",
            "1122334455667788-99aa-bbccddeeff00-1",
            "+1223344-5566-7788-99aa-bbccddeeff00",
        ] {
            assert_eq!(parse_uuid(bad), None, "{bad}");
        }
    }

    /// 请求的每个字节，照协议手写。
    #[test]
    fn requests() {
        let plain = tcp_request(&UUID, None, &addr("example.com:443")).unwrap();
        let expected = [&[0][..], &UUID, &[0, 1, 0x01, 0xbb, 2, 11], b"example.com"];
        assert_eq!(plain, expected.concat());

        let flow = tcp_request(&UUID, Some(FLOW_VISION), &addr("[::1]:80")).unwrap();
        let expected = [
            &[0][..],
            &UUID,
            &[18, 0x0a, 16],
            b"xtls-rprx-vision",
            &[1, 0, 80, 3],
            &[0; 15],
            &[1],
        ];
        assert_eq!(flow, expected.concat());

        let mut udp = udp_request(&UUID, None);
        udp.extend(udp_open(&addr("1.2.3.4:53")).unwrap());
        let expected = [
            &[0][..],
            &UUID,
            &[0, 3],
            &[0, 12, 0, 0, 1, 0, 2, 0, 53, 1, 1, 2, 3, 4],
        ];
        assert_eq!(udp, expected.concat());

        let long = Address::Domain("a".repeat(256), 1);
        assert!(tcp_request(&UUID, None, &long).is_err());
        assert!(udp_open(&Address::Domain(String::new(), 1)).is_err());
    }

    #[test]
    fn udp_frames() {
        let mut buf = Vec::new();
        (UDP.write_head)(&mut buf, &addr("1.2.3.4:53"), 5).unwrap();
        let frame = [0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 1, 2, 3, 4, 0, 5];
        assert_eq!(buf, frame);
        // 逐字节喂：不完整时说还要多少，不会多要
        for n in 0..frame.len() {
            let needed = decode_udp_head(&frame[..n]).unwrap().unwrap_err();
            assert!(needed > n && needed <= frame.len(), "{n}: {needed}");
        }
        let head = |b: &[u8]| decode_udp_head(b).unwrap().unwrap();
        let from = UdpFrom::Addr(addr("1.2.3.4:53"));
        assert_eq!(
            head(&frame),
            UdpHead {
                from,
                size: frame.len(),
                len: 5
            }
        );
        // 没写地址；保活（不带、带数据）；没有数据的 Keep；地址后面还有别的字段
        let of = |from, size, len| UdpHead { from, size, len };
        assert_eq!(head(&[0, 4, 0, 0, 2, 1, 0, 9]), of(UdpFrom::First, 8, 9));
        assert_eq!(head(&[0, 4, 0, 0, 4, 0]), of(UdpFrom::NotPacket, 6, 0));
        assert_eq!(
            head(&[0, 4, 0, 0, 4, 1, 0, 7]),
            of(UdpFrom::NotPacket, 8, 7)
        );
        assert_eq!(head(&[0, 4, 0, 0, 2, 0]), of(UdpFrom::NotPacket, 6, 0));
        let mut extra = vec![0, 14, 0, 0, 2, 1, 2, 0, 53, 1, 1, 2, 3, 4, 7, 7, 0, 5];
        assert_eq!(head(&extra).size, 18);
        // 结束、出错的标志
        for bad in [[0, 4, 0, 0, 3, 0], [0, 4, 0, 0, 2, 2]] {
            let e = decode_udp_head(&bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
        }
        // 格式不对：元数据太短、太长，New，不是 UDP，地址类型不对、不完整
        extra[9] = 9;
        for bad in [
            &[0, 3][..],
            &[0xff, 0xff],
            &[0, 4, 0, 0, 1, 0],
            &[0, 5, 0, 0, 2, 1, 1],
            &extra,
            &[0, 6, 0, 0, 2, 1, 2, 0],
        ] {
            let e = decode_udp_head(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{bad:?}");
        }
        // 写不出去时缓冲不变
        assert!((UDP.write_head)(&mut buf, &addr("1.2.3.4:53"), MAX_UDP).is_ok());
        let before = buf.len();
        assert!((UDP.write_head)(&mut buf, &addr("1.2.3.4:53"), MAX_UDP + 1).is_err());
        assert!((UDP.write_head)(&mut buf, &Address::Domain("a".repeat(256), 1), 1).is_err());
        assert_eq!(buf.len(), before);
    }
}
