//! Happy Eyeballs（RFC 8305）：几个地址错开着连，谁先连上用谁。

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

/// 拨号时没等到的那种记录，还在查。查到的 IP 已经去掉了和先到的重复的；查询失败时是空的。
/// 有总时限（`dns::QUERY_TIMEOUT`），不会一直等下去。丢掉它不会取消查询：查询由任务推动着查完，
/// 结果照样进缓存、借来的连接照样还回池里（有查询在排队等名额、任务满了时例外，见 dns/flight.rs）。
pub type Late = Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send>>;

/// [`Dialer::tcp_any`] 的竞速：`connect` 连一个地址。单独拿出来，计时可以用假的连接测。
pub(super) async fn race<'a, T, F>(
    ips: &[IpAddr],
    mut late: Option<Late>,
    port: u16,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>> + Send + 'a,
{
    let mut queue = VecDeque::from(interleave(ips));
    let mut attempts = Attempts(Vec::new());
    let mut error = None;
    // 下一个尝试最晚什么时候开始：上一个开始之后 ATTEMPT_DELAY（RFC 8305 第 5 节）。只在开始新的尝试时重新定：
    // 晚到的解析结果、别的尝试失败都不让它从头计时，否则一种协议不通的网络上下一个尝试会被一推再推
    let delay = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(delay);
    // 马上开始下一个：第一个，或者刚有一个尝试失败了
    let mut start = true;
    loop {
        if start || attempts.0.is_empty() {
            start = false;
            match queue.pop_front() {
                Some(ip) => {
                    attempts
                        .0
                        .push(Box::pin(connect(SocketAddr::new(ip, port))));
                    delay
                        .as_mut()
                        .reset(tokio::time::Instant::now() + ATTEMPT_DELAY);
                }
                // 全部失败，返回最后一个错误
                None if attempts.0.is_empty() && late.is_none() => {
                    return Err(error.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "没有能连的 IP")
                    }));
                }
                None => {}
            }
        }
        tokio::select! {
            result = attempts.next(), if !attempts.0.is_empty() => match result {
                // 返回时其余还在进行的尝试跟着 attempts 一起丢掉
                Ok(stream) => return Ok(stream),
                // 不等计时，马上开始下一个
                Err(e) => {
                    error = Some(e);
                    start = true;
                }
            },
            () = &mut delay, if !queue.is_empty() => start = true,
            found = arrive(&mut late) => {
                late = None;
                // 晚到的是另一种协议，从它开始和剩下的交替
                let rest: Vec<_> = found.into_iter().chain(queue).collect();
                queue = interleave(&rest).into();
            }
        }
    }
}

/// 两次尝试之间最多等多久（RFC 8305 建议 250ms）。
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// 等晚到的解析结果，没有就一直等（这个分支不会被选中）。
async fn arrive(late: &mut Option<Late>) -> Vec<IpAddr> {
    match late {
        Some(late) => late.await,
        None => std::future::pending().await,
    }
}

/// 同时进行的连接尝试。在调用方的 future 里轮询，不另开任务：连接被取消（比如停止内核）时它们一起结束。
struct Attempts<'a, T>(Vec<Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>>);

impl<T> Attempts<'_, T> {
    /// 等下一个结束的尝试。尝试最多几个，每次唤醒都挨个查一遍就行。
    async fn next(&mut self) -> io::Result<T> {
        poll_fn(|cx| {
            for i in 0..self.0.len() {
                if let Poll::Ready(result) = self.0[i].as_mut().poll(cx) {
                    drop(self.0.swap_remove(i));
                    return Poll::Ready(result);
                }
            }
            Poll::Pending
        })
        .await
    }
}

/// 把 IP 按 v4/v6 交替排列，以解析结果里第一个 IP 的协议开头，同协议内保持原顺序。
/// 例如 [v6a, v6b, v4a] → [v6a, v4a, v6b]
pub(super) fn interleave(ips: &[IpAddr]) -> Vec<IpAddr> {
    let Some(first) = ips.first() else {
        return Vec::new();
    };
    let first_is_v6 = first.is_ipv6();
    let (primary, secondary): (Vec<IpAddr>, Vec<IpAddr>) =
        ips.iter().partition(|ip| ip.is_ipv6() == first_is_v6);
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
mod tests;
