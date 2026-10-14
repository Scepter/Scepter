use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::dns::{Dns, Purpose};
use crate::session::{Address, Metadata};

/// 直连：本机直接连目标。
pub struct Direct;

impl Direct {
    pub async fn connect(&self, meta: &Metadata, dns: &Dns) -> io::Result<TcpStream> {
        dial(&meta.dst, meta.resolved, dns).await
    }
}

/// 直接连一个地址。其他出站连自己的服务器时也用它。
///
/// `resolved`：路由时已经解析出的 IP。有就直接复用，保证"判断用的 IP = 实际连接的 IP"
/// （相当于设计里的 `reuse: always`；只有一个 DNS 来源时，same-upstream 和它等价）。
pub async fn dial(dst: &Address, resolved: Option<IpAddr>, dns: &Dns) -> io::Result<TcpStream> {
    let (domain, port) = match dst {
        Address::Ip(addr) => return TcpStream::connect(addr).await,
        Address::Domain(domain, port) => (domain, *port),
    };
    if let Some(ip) = resolved {
        return TcpStream::connect(SocketAddr::new(ip, port)).await;
    }
    let ips = dns.resolve(domain, Purpose::Dial).await?;
    connect_any(ips, port).await
}

/// 两次尝试之间最多等多久（RFC 8305 建议 250ms）。
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// 从多个候选 IP 里连上一个（Happy Eyeballs，RFC 8305 的简化版）。
///
/// 先连第一个；ATTEMPT_DELAY 内没有结果就不再等它，同时开始连下一个，谁先连上用谁。
/// 某个尝试失败时立刻开始下一个。IPv4 和 IPv6 交替排列，
/// 这样一种协议不通时，另一种协议最多只晚 ATTEMPT_DELAY 开始。
async fn connect_any(ips: Vec<IpAddr>, port: u16) -> io::Result<TcpStream> {
    let mut queue = interleave(ips).into_iter();
    let mut attempts = JoinSet::new();
    let first = queue.next().expect("resolve 保证至少有一个 IP");
    attempts.spawn(TcpStream::connect(SocketAddr::new(first, port)));

    // 循环里 attempts 始终不为空：每次有尝试结束，要么返回，要么补上下一个
    loop {
        tokio::select! {
            Some(joined) = attempts.join_next() => {
                let err = match joined.expect("连接任务不会 panic") {
                    // 返回时 attempts 被丢弃，其余还在进行的尝试会被自动取消
                    Ok(stream) => return Ok(stream),
                    Err(e) => e,
                };
                match queue.next() {
                    Some(ip) => {
                        attempts.spawn(TcpStream::connect(SocketAddr::new(ip, port)));
                    }
                    // 全部失败，返回最后一个错误
                    None if attempts.is_empty() => return Err(err),
                    None => {}
                }
            }
            _ = tokio::time::sleep(ATTEMPT_DELAY), if !queue.as_slice().is_empty() => {
                let ip = queue.next().expect("刚检查过不为空");
                attempts.spawn(TcpStream::connect(SocketAddr::new(ip, port)));
            }
        }
    }
}

/// 把 IP 按 v4/v6 交替排列，以解析结果里第一个 IP 的协议开头，同协议内保持原顺序。
/// 例如 [v6a, v6b, v4a] → [v6a, v4a, v6b]
fn interleave(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let Some(first) = ips.first() else { return ips };
    let first_is_v6 = first.is_ipv6();
    let (primary, secondary): (Vec<_>, Vec<_>) =
        ips.into_iter().partition(|ip| ip.is_ipv6() == first_is_v6);
    let mut secondary = secondary.into_iter();
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    for ip in primary {
        out.push(ip);
        out.extend(secondary.next());
    }
    out.extend(secondary);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleave_families() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let input = vec![ip("::1"), ip("::2"), ip("::3"), ip("1.1.1.1")];
        let expected = vec![ip("::1"), ip("1.1.1.1"), ip("::2"), ip("::3")];
        assert_eq!(interleave(input), expected);
        assert_eq!(interleave(vec![]), Vec::<IpAddr>::new());
    }
}
