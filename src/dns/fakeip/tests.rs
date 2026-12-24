use super::*;

fn pool(v4: &str, v6: Option<&str>, limit: usize) -> Arc<FakeIp> {
    let pool = FakeIp::new(
        Some(v4.parse().unwrap()),
        v6.map(|n| n.parse().unwrap()),
        limit,
        Duration::ZERO,
    )
    .unwrap();
    // 测试里固定起始代数
    set_start(&pool, 0);
    Arc::new(pool)
}

fn set_start(pool: &FakeIp, start: u64) {
    for g in &pool.generations {
        g.store(start, Ordering::Relaxed);
    }
}

fn domain(pool: &Arc<FakeIp>, ip: IpAddr) -> Option<Arc<str>> {
    pool.domain(ip).map(|(domain, _)| domain)
}

fn get(pool: &FakeIp, domain: &str, v6: bool) -> Option<IpAddr> {
    pool.assign(domain, v6).unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn assign_and_look_back() {
    let pool = pool("198.18.0.0/15", Some("fc00::/18"), 16);
    let a4 = get(&pool, "a.com", false).unwrap();
    let a6 = get(&pool, "a.com", true).unwrap();
    assert_eq!(a4, ip("198.18.0.1"), "跳过网段地址");
    assert_eq!(a6, ip("fc00::1"), "A 和 AAAA 共用一个槽");
    assert_eq!(get(&pool, "a.com", false), Some(a4), "同一个域名同一个地址");
    assert_eq!(get(&pool, "b.com", false), Some(ip("198.18.0.2")));
    assert_eq!(domain(&pool, a4).as_deref(), Some("a.com"));
    assert_eq!(domain(&pool, a6).as_deref(), Some("a.com"));
    // 池里、但还没分出去的地址
    assert_eq!(domain(&pool, ip("198.18.0.3")), None);
    assert_eq!(domain(&pool, ip("198.18.0.17")), None, "第 1 代还没发");
    assert!(pool.contains(ip("198.19.255.255")));
    assert!(!pool.contains(ip("198.20.0.1")));
    assert!(!pool.contains(ip("fc00:4000::1")));
}

/// 满了回收最久没用的槽，换一代：旧地址变成 miss，新域名拿到新地址。
#[test]
fn recycle_least_recent() {
    // /28 能发 14 个地址，4 个槽能放 3 轮
    let pool = pool("10.0.0.0/28", None, 4);
    for (i, d) in ["a", "b", "c", "d"].iter().enumerate() {
        assert_eq!(
            get(&pool, d, false),
            Some(IpAddr::from([10, 0, 0, i as u8 + 1]))
        );
    }
    // a 被连接用过，最久没用的变成 b
    assert!(domain(&pool, ip("10.0.0.1")).is_some());
    let e = get(&pool, "e", false).unwrap();
    assert_eq!(e, ip("10.0.0.6"), "b 的槽（1）第 1 代：1 + 1×4 + 1");
    assert_eq!(
        domain(&pool, ip("10.0.0.2")),
        None,
        "b 的旧地址是 miss，不是 e"
    );
    assert_eq!(domain(&pool, e).as_deref(), Some("e"));
    assert_eq!(get(&pool, "a", false), Some(ip("10.0.0.1")), "a 还在");
    // b 再来：回收 c 的槽
    assert_eq!(get(&pool, "b", false), Some(ip("10.0.0.7")));
    assert_eq!(pool.inner.lock().unwrap().index.len(), 4);
}

/// 代数绕回来后同一个槽重新用第 0 代的地址。
#[test]
fn generations_wrap() {
    // /29 能发 6 个地址，2 个槽放 3 轮
    let pool = pool("10.0.0.0/29", None, 2);
    let mut seen = Vec::new();
    for d in ["a", "b", "c", "d", "e", "f", "g", "h"] {
        seen.push(get(&pool, d, false).unwrap());
    }
    let first: Vec<IpAddr> = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
        .iter()
        .map(|s| ip(s))
        .collect();
    assert_eq!(seen[..4], first[..]);
    assert_eq!(seen[6], ip("10.0.0.1"), "槽 0 的第 3 代 = 第 0 代");
    assert_eq!(domain(&pool, ip("10.0.0.1")).as_deref(), Some("g"));
    assert_eq!(
        domain(&pool, ip("10.0.0.5")),
        None,
        "槽 0 第 2 代的地址已经过时"
    );
}

#[test]
fn slots_limited_by_range() {
    let pool = pool("10.0.0.0/30", None, 100);
    assert_eq!(pool.slots, 2, "/30 只有 2 个能发的地址");
    assert!(
        FakeIp::new(
            Some("10.0.0.0/31".parse().unwrap()),
            None,
            10,
            Duration::ZERO
        )
        .is_err()
    );
    assert!(FakeIp::new(None, None, 10, Duration::ZERO).is_err());
    // 很大的 IPv6 池不会溢出
    let big = FakeIp::new(None, Some("2000::/3".parse().unwrap()), 8, Duration::ZERO).unwrap();
    assert!(get(&big, "a", true).is_some());
    assert_eq!(get(&big, "a", false), None, "没有 IPv4 池");
}

/// 起始代数不同（重启后），同一个槽发的地址不同。
#[test]
fn start_generation() {
    let pool = pool("10.0.0.0/28", None, 4);
    set_start(&pool, 1);
    assert_eq!(get(&pool, "a", false), Some(ip("10.0.0.5")));
    assert_eq!(domain(&pool, ip("10.0.0.1")), None);
}

/// 发出的地址在保留期内不回收：满了而且都没过保留期时这次分不出来。
#[test]
fn keep_answered() {
    let pool = Arc::new(
        FakeIp::new(
            Some("10.0.0.0/28".parse().unwrap()),
            None,
            2,
            Duration::from_secs(3600),
        )
        .unwrap(),
    );
    assert!(pool.assign("a", false).unwrap().is_some());
    assert!(pool.assign("b", false).unwrap().is_some());
    assert!(pool.assign("c", false).is_err());
    assert!(pool.assign("a", false).unwrap().is_some(), "已有的照常回答");
}

/// UDP flow 的 Lease：槽被回收后失效；续期让槽不被回收。
#[test]
fn lease() {
    let pool = pool("10.0.0.0/28", None, 2);
    let a = get(&pool, "a", false).unwrap();
    let (_, lease) = pool.domain(a).unwrap();
    assert!(lease.valid());
    assert!(pool.domain(ip("10.0.0.2")).is_none(), "槽还没用上");
    get(&pool, "b", false);
    lease.keep_alive();
    // a 续过期，最久没用的是 b
    get(&pool, "c", false);
    assert!(lease.valid());
    assert_eq!(domain(&pool, ip("10.0.0.2")), None);
    get(&pool, "d", false);
    get(&pool, "e", false);
    assert!(!lease.valid(), "a 的槽被回收了");
    assert!(pool.domain(a).is_none());
}

/// 保留期从最后一次用算起（反查也算），所以链尾总是最早用的那个，只看它就够了。
#[test]
fn keep_counts_last_use() {
    let pool = Arc::new(
        FakeIp::new(
            Some("10.0.0.0/28".parse().unwrap()),
            None,
            2,
            Duration::from_millis(50),
        )
        .unwrap(),
    );
    let a = pool.assign("a", false).unwrap().unwrap();
    std::thread::sleep(Duration::from_millis(60));
    let b = pool.assign("b", false).unwrap().unwrap();
    // a 刚被连接用过，保留期重新算：两个都在保留期内
    assert!(domain(&pool, a).is_some());
    assert!(pool.assign("c", false).is_err());
    std::thread::sleep(Duration::from_millis(60));
    // 都过了保留期：回收链尾 b（比 a 早用）
    assert!(pool.assign("c", false).unwrap().is_some());
    assert_eq!(domain(&pool, b), None);
    assert!(domain(&pool, a).is_some());
}

/// 和本机、组播、IPv4 映射的 IPv6 这些网段重叠的不能当地址池。
#[test]
fn reserved() {
    for v4 in ["127.0.0.0/24", "224.0.0.0/8", "0.0.0.0/0"] {
        assert!(
            FakeIp::new(Some(v4.parse().unwrap()), None, 8, Duration::ZERO).is_err(),
            "{v4}"
        );
    }
    for v6 in ["::ffff:0:0/96", "::/0", "fe80::/64"] {
        assert!(
            FakeIp::new(None, Some(v6.parse().unwrap()), 8, Duration::ZERO).is_err(),
            "{v6}"
        );
    }
}
