use super::*;
use crate::dial::Dialer;

#[test]
fn interleave_families() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let input = vec![ip("::1"), ip("::2"), ip("::3"), ip("1.1.1.1")];
    let expected = vec![ip("::1"), ip("1.1.1.1"), ip("::2"), ip("::3")];
    assert_eq!(interleave(&input), expected);
    assert_eq!(interleave(&[]), Vec::<IpAddr>::new());
}

/// 假的连接：连 `ip` 时怎么样。Ok、Err 都在给定的毫秒后出结果，None 是一直连不上（黑洞）。
fn fake(plan: &[(IpAddr, Option<Result<u64, u64>>)], addr: SocketAddr) -> FakeConnect {
    let outcome = plan.iter().find(|(ip, _)| *ip == addr.ip()).unwrap().1;
    Box::pin(async move {
        match outcome {
            None => std::future::pending().await,
            Some(Ok(ms)) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(addr)
            }
            Some(Err(ms)) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Err(io::ErrorKind::ConnectionRefused.into())
            }
        }
    })
}

type FakeConnect = Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>>;

/// RFC 8305：下一个尝试在上一个开始后 ATTEMPT_DELAY 开始，晚到的解析结果不让它重新计时；
/// 某个尝试失败了，下一个马上开始，不管还有没有别的在连。
#[tokio::test(start_paused = true)]
async fn attempt_timing() {
    let v6 = |n| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, n]);
    let v4 = |n| IpAddr::from([192, 0, 2, n]);
    let ms = Duration::from_millis;

    // IPv6 是黑洞，A 记录 200ms 时才到：IPv4 在 250ms 开始，不是 450ms
    let plan = [(v6(1), None), (v4(1), Some(Ok(0)))];
    let late: Late = Box::pin(async move {
        tokio::time::sleep(ms(200)).await;
        vec![v4(1)]
    });
    let start = tokio::time::Instant::now();
    let got = race(&[v6(1)], Some(late), 443, |a| fake(&plan, a)).await;
    assert_eq!(got.unwrap().ip(), v4(1));
    assert_eq!(start.elapsed(), ms(250));

    // 第一个是黑洞；第二个 250ms 开始，100ms 后被拒绝：第三个在 350ms 马上开始，不是 600ms
    let plan = [(v6(1), None), (v4(1), Some(Err(100))), (v6(2), Some(Ok(0)))];
    let start = tokio::time::Instant::now();
    let got = race(&[v6(1), v6(2), v4(1)], None, 443, |a| fake(&plan, a)).await;
    assert_eq!(got.unwrap().ip(), v6(2));
    assert_eq!(start.elapsed(), ms(350));

    // 都失败：返回最后一个错误
    let plan = [(v4(1), Some(Err(10))), (v4(2), Some(Err(20)))];
    let got = race(&[v4(1), v4(2)], None, 443, |a| fake(&plan, a)).await;
    assert_eq!(got.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
}

/// 手上的 IP 都连不上时，等晚到的解析结果，用它连上。
#[tokio::test]
async fn late_ips_join() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // 只监听了 IPv4，IPv6 的回环地址上这个端口连不上
    let refused: IpAddr = "::1".parse().unwrap();
    let late: Late = Box::pin(async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        vec![IpAddr::from([127, 0, 0, 1])]
    });
    let dialer = Dialer::default();
    let stream = dialer.tcp_any(&[refused], Some(late), port).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap().port(), port);

    // 没有晚到的：返回最后一个错误
    assert!(dialer.tcp_any(&[refused], None, port).await.is_err());
}
