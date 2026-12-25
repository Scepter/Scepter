//! 按当前 Wi-Fi 的名字匹配（docs/design/network-change.md 第 3 节）。路由规则和 DNS 分流表的 `ssid` 条件共用。
//!
//! 配置里出现过的名字各有一个编号（[`Ssid`]），规则里存的、匹配时比的都是编号，只在名字变的时候查一次字符串。
//! 现在的编号由 [`Current`] 读，一次判决只读一次：判到一半换了 Wi-Fi 时，前后的规则看到的还是同一个，
//! 不会两条规则都错过、落到兜底上。

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::{Context, bail};

/// 名字最长多少字节（IEEE 802.11）。
const MAX_LEN: usize = 32;

/// 一个名字的编号。[`UNKNOWN`](Self::UNKNOWN) 不会出现在规则里。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ssid(u32);

impl Ssid {
    /// 不知道名字、没连 Wi-Fi，或者配置里没提到这个名字。
    pub const UNKNOWN: Ssid = Ssid(0);
}

/// 读现在的 Wi-Fi。路由和 DNS 各拿一份。
#[derive(Clone, Default)]
pub struct Current(Arc<AtomicU32>);

impl Current {
    pub fn get(&self) -> Ssid {
        Ssid(self.0.load(Ordering::Acquire))
    }
}

/// 一份配置里提到的所有名字和 `ssid` 条件。
#[derive(Default)]
pub struct Ssids {
    /// 编号是下标加一。
    names: Vec<String>,
    conditions: Vec<Vec<Ssid>>,
    current: Current,
}

impl Ssids {
    /// 登记一个条件，换成编号。没写（空列表）的还是空的。
    /// 名字逐字节比较：分大小写，空格也算，不做 Unicode 归一化。
    pub fn add(&mut self, names: &[String]) -> anyhow::Result<Vec<Ssid>> {
        let mut condition = Vec::with_capacity(names.len());
        for (i, name) in names.iter().enumerate() {
            check(name).with_context(|| format!("match.ssid 第 {} 项", i + 1))?;
            condition.push(match self.find(name) {
                Ssid::UNKNOWN => {
                    self.names.push(name.clone());
                    self.find(name)
                }
                known => known,
            });
        }
        if !condition.is_empty() {
            self.conditions.push(condition.clone());
        }
        Ok(condition)
    }

    /// 一个条件都没有：不用知道 Wi-Fi 的名字。
    pub fn is_empty(&self) -> bool {
        self.conditions.is_empty()
    }

    pub fn current(&self) -> Current {
        self.current.clone()
    }

    /// 现在的 Wi-Fi 是 `name`（None：不知道，或者没连）。返回有没有哪个条件的结果变了。
    /// 不能几个线程同时调。
    pub fn set(&self, name: Option<&str>) -> bool {
        let old = self.current.get();
        let new = name.map_or(Ssid::UNKNOWN, |name| self.find(name));
        self.current.0.store(new.0, Ordering::Release);
        self.conditions
            .iter()
            .any(|c| c.contains(&old) != c.contains(&new))
    }

    fn find(&self, name: &str) -> Ssid {
        let at = self.names.iter().position(|n| n == name);
        at.map_or(Ssid::UNKNOWN, |i| Ssid(i as u32 + 1))
    }
}

fn check(name: &str) -> anyhow::Result<()> {
    if name.is_empty() {
        bail!("不能是空的");
    }
    // C 接口的名字以 NUL 结尾，带 NUL 的报不进来
    if name.contains('\0') {
        bail!("不能有 NUL 字符");
    }
    if name.len() > MAX_LEN {
        bail!("`{name}` 太长：Wi-Fi 的名字最多 {MAX_LEN} 字节");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn hits_and_changes() {
        let mut all = Ssids::default();
        assert!(all.add(&[]).unwrap().is_empty() && all.is_empty());
        let both = all.add(&names(&["Home", "Office"])).unwrap();
        let home = all.add(&names(&["Home"])).unwrap();
        let now = all.current();
        let hit = |c: &[Ssid]| c.contains(&now.get());
        assert!(!hit(&both) && !hit(&home), "还不知道名字时不命中");

        assert!(all.set(Some("Home")));
        assert!(hit(&both) && hit(&home));
        assert!(!all.set(Some("Home")), "同名：mesh 漫游");
        assert!(all.set(Some("Office")), "只有一个条件变了也算");
        assert!(hit(&both) && !hit(&home));
        assert!(all.set(Some("Cafe")));
        assert!(!all.set(Some("Airport")), "都没提到的名字之间不算变");
        assert!(!all.set(None));
        // 逐字节比较
        assert!(!all.set(Some("home")) && !all.set(Some("Home ")));
    }

    /// 名字换了，但没有哪个条件的结果变：不用关连接。
    #[test]
    fn same_result() {
        let mut all = Ssids::default();
        all.add(&names(&["Home", "Office"])).unwrap();
        assert!(all.set(Some("Home")));
        assert!(!all.set(Some("Office")));
    }

    #[test]
    fn bad_names() {
        let mut all = Ssids::default();
        assert!(all.add(&names(&["Home", ""])).is_err());
        assert!(all.add(&names(&["Ho\0me"])).is_err());
        assert!(all.add(&names(&[&"字".repeat(11)])).is_err());
        assert!(all.add(&names(&[&"a".repeat(32)])).is_ok());
    }
}
