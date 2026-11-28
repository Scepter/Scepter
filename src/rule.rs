//! 路由规则和 DNS 分流表共有的匹配条件。两边各自的条件（端口、IP、purpose……）也用 [`any_of`] 判断。

use crate::domain::DomainPattern;

/// 同一字段的列表内是"或"：有一个满足就算满足。列表为空表示没写这个条件，不参与判断。
pub fn any_of<T>(list: &[T], f: impl Fn(&T) -> bool) -> bool {
    list.is_empty() || list.iter().any(f)
}

/// 入站和域名两个条件。
pub struct Common {
    inbound: Vec<String>,
    domain: Vec<DomainPattern>,
}

impl Common {
    pub fn new(inbound: &[String], domain: &[String]) -> Self {
        Common {
            inbound: inbound.to_vec(),
            domain: domain.iter().map(|d| DomainPattern::parse(d)).collect(),
        }
    }

    /// `domain` 是目标域名（已经 normalize），目标不是域名时为 None：写了域名条件的规则不会命中。
    /// `inbound` 同理：内核自己拨号时没有入站，写了入站条件的规则不会命中。
    pub fn matches(&self, inbound: Option<&str>, domain: Option<&str>) -> bool {
        any_of(&self.inbound, |t| Some(t.as_str()) == inbound)
            && (self.domain.is_empty()
                || domain.is_some_and(|d| self.domain.iter().any(|p| p.matches(d))))
    }

    /// 引用的入站 tag，加载配置时用来检查有没有写错。
    pub fn inbound_tags(&self) -> &[String] {
        &self.inbound
    }
}
