//! 域名匹配。路由规则和 DNS 分流表共用。

pub enum DomainPattern {
    /// `example.com`
    Exact(String),
    /// `+.example.com`：本身和所有子域名
    Suffix(String),
}

impl DomainPattern {
    pub fn parse(s: &str) -> Self {
        let s = normalize(s);
        match s.strip_prefix("+.") {
            Some(suffix) => DomainPattern::Suffix(suffix.to_string()),
            None => DomainPattern::Exact(s),
        }
    }

    /// `domain` 要先经过 [`normalize`]。
    pub fn matches(&self, domain: &str) -> bool {
        match self {
            DomainPattern::Exact(d) => domain == d,
            DomainPattern::Suffix(s) => {
                // a.example.com 以 ".example.com" 结尾；不能只判断 ends_with("example.com")，
                // 否则 badexample.com 也会命中
                domain == s
                    || (domain.len() > s.len()
                        && domain.ends_with(s.as_str())
                        && domain.as_bytes()[domain.len() - s.len() - 1] == b'.')
            }
        }
    }
}

/// 域名不区分大小写，末尾的点（`example.com.`）也去掉。
pub fn normalize(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_pattern() {
        let exact = DomainPattern::parse("Example.com.");
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("a.example.com"));

        let suffix = DomainPattern::parse("+.example.com");
        assert!(suffix.matches("example.com"));
        assert!(suffix.matches("a.b.example.com"));
        assert!(!suffix.matches("badexample.com"));
        assert!(!suffix.matches("com"));
    }
}
