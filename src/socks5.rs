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

pub const METHOD_NO_AUTH: u8 = 0;
pub const METHOD_NONE_ACCEPTABLE: u8 = 0xff;

pub const REPLY_SUCCEEDED: u8 = 0;
pub const REPLY_GENERAL_FAILURE: u8 = 1;
pub const REPLY_COMMAND_NOT_SUPPORTED: u8 = 7;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;

pub async fn read_addr<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Address> {
    let atyp = r.read_u8().await?;
    let addr = match atyp {
        ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Address::from_ip(Ipv4Addr::from(ip).into(), port)
        }
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Address::from_ip(Ipv6Addr::from(ip).into(), port)
        }
        ATYP_DOMAIN => {
            let len = r.read_u8().await? as usize;
            if len == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "域名为空"));
            }
            let mut domain = vec![0u8; len];
            r.read_exact(&mut domain).await?;
            let domain = String::from_utf8(domain)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "域名不是合法的 UTF-8"))?;
            let port = r.read_u16().await?;
            Address::from_host(domain, port)
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("未知的地址类型 {atyp}"),
            ));
        }
    };
    Ok(addr)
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
