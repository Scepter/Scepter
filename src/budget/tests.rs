use std::sync::atomic::Ordering;

use super::*;

/// 拿多少还多少：不够时拿不到也不扣；分出去、并回来的额度各自还对数；空的额度也能拿。
#[test]
fn byte_budget_accounting() {
    let rejected = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let count = rejected.clone();
    let budget = Arc::new(ByteBudget::with_rejection(100, move || {
        count.fetch_add(1, Ordering::Relaxed);
    }));
    let mut a = budget.try_take(60).unwrap();
    assert!(budget.try_take(41).is_none(), "不够");
    assert_eq!(budget.available(), 40);
    let empty = budget.try_take(0).unwrap();
    assert_eq!(empty.bytes(), 0);
    let b = budget.try_take(40).unwrap();
    assert_eq!(budget.available(), 0);

    let part = a.split(25).unwrap();
    assert!(a.split(36).is_none(), "不够分");
    assert_eq!((a.bytes(), part.bytes()), (35, 25));
    drop(part);
    assert_eq!(budget.available(), 25);
    a.merge(b);
    assert_eq!(a.bytes(), 75);
    drop((a, empty));
    assert_eq!(budget.available(), 100);
    assert_eq!(rejected.load(Ordering::Relaxed), 1);
    assert!(budget.hold(b"x").is_none());
    assert_eq!(rejected.load(Ordering::Relaxed), 2);
}

/// 很多线程同时拿、还，最后一个字节不多不少：拿不到的不扣，还的不丢。
#[test]
fn byte_budget_concurrent() {
    let total = 1000;
    let budget = Arc::new(ByteBudget::new(total));
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let mut held = Vec::new();
                for n in 0..20_000 {
                    if let Some(permit) = budget.try_take(1 + (i + n) % 97) {
                        held.push(permit);
                    }
                    if held.len() > 4 {
                        held.swap_remove(n % held.len());
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(budget.available(), total);
}

/// 预算按数据算（小包最少 MIN_PACKET_CHARGE），空位不算；加包头不挪数据，空位不够时也对。
#[test]
fn held_prepend() {
    let budget = Arc::new(ByteBudget::new(MIN_PACKET_CHARGE + 6));
    let mut held = Held::with_headroom(&budget, b"data", 4).unwrap();
    assert_eq!(budget.available(), 6);
    held.prepend(b"hd");
    assert_eq!(held.data(), b"hddata");
    held.prepend(b"xyz");
    assert_eq!(held.data(), b"xyzhddata");
    assert!(Held::new(&budget, &[0; 7]).is_none(), "超出预算");
    drop(held);
    assert_eq!(budget.available(), MIN_PACKET_CHARGE + 6);
}

/// 原包包头存在空位里、不算预算；放不下就不存；加了代理协议的包头（原地或者挪数据）后就没有了，
/// 数据只有包头和载荷。
#[test]
fn held_quote() {
    let budget = Arc::new(ByteBudget::new(MIN_PACKET_CHARGE + 96));
    let mut held = Held::with_headroom(&budget, b"data", 8).unwrap();
    assert_eq!(held.quote(), None);
    assert!(!held.set_quote(&[1; 9]), "空位放不下");
    assert!(held.set_quote(&[1, 2, 3]));
    assert_eq!(held.quote(), Some(&[1, 2, 3][..]));
    assert_eq!(held.data(), b"data");
    assert_eq!(budget.available(), 96, "包头不算预算");
    held.prepend(b"hd");
    assert_eq!(held.quote(), None, "原地加包头后就没有了");
    assert_eq!(held.data(), b"hddata");

    drop(held);
    let mut held = Held::with_headroom(&budget, b"data", 4).unwrap();
    assert!(held.set_quote(&[1; 4]));
    held.prepend(b"longhead");
    assert_eq!(held.quote(), None, "挪数据后也没有了");
    assert_eq!(held.data(), b"longheaddata");
    drop(held);
    assert_eq!(budget.available(), MIN_PACKET_CHARGE + 96);
}
