//! 路由规则和 DNS 分流表共有的匹配条件。两边各自的条件（端口、IP、purpose……）也用 [`any_of`] 判断。

use crate::domain::{DomainFields, DomainMatcher};
use crate::ssid::Ssid;

/// 同一字段的列表内是"或"：有一个满足就算满足。列表为空表示没写这个条件，不参与判断。
pub fn any_of<T>(list: &[T], f: impl Fn(&T) -> bool) -> bool {
    list.is_empty() || list.iter().any(f)
}

/// 入站、Wi-Fi 和域名三个条件。域名条件是四个字段合起来的一个（见 [`DomainMatcher`]）。
pub struct Common {
    inbound: Vec<String>,
    ssid: Vec<Ssid>,
    domain: DomainMatcher,
}

impl Common {
    /// 域名写法不对时报错（说明是哪个字段的第几项）。
    pub fn new(inbound: &[String], ssid: Vec<Ssid>, domain: DomainFields) -> anyhow::Result<Self> {
        Ok(Common {
            inbound: inbound.to_vec(),
            ssid,
            domain: DomainMatcher::new(domain)?,
        })
    }

    /// `domain` 是目标域名（已经 normalize），目标不是域名时为 None：写了域名条件的规则不会命中。
    /// `inbound` 同理：内核自己拨号时没有入站，写了入站条件的规则不会命中。
    /// `ssid` 是现在的 Wi-Fi，一次判决里的每条规则要用同一个。
    pub fn matches(&self, inbound: Option<&str>, ssid: Ssid, domain: Option<&str>) -> bool {
        any_of(&self.inbound, |t| Some(t.as_str()) == inbound)
            && any_of(&self.ssid, |&s| s == ssid)
            && (self.domain.is_empty() || domain.is_some_and(|d| self.domain.matches(d)))
    }

    /// 写了 `ssid` 条件没有。
    pub fn has_ssid(&self) -> bool {
        !self.ssid.is_empty()
    }

    /// 引用的入站 tag，加载配置时用来检查有没有写错。
    pub fn inbound_tags(&self) -> &[String] {
        &self.inbound
    }
}
