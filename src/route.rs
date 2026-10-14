//! 路由：决定一条连接交给哪个出站。
//!
//! 从上往下匹配，命中第一条就停止。
//! 遇到第一条需要 IP 的规则时才解析域名，结果记在 Metadata 上，后面的规则直接用。

use ipnet::IpNet;

use crate::config::{MatchConfig, RouteConfig};
use crate::dns::Dns;
use crate::session::{Address, Metadata};

pub struct Router {
    rules: Vec<Rule>,
    final_outbound: String,
}

struct Rule {
    inbound: Vec<String>,
    port: Vec<u16>,
    domain: Vec<DomainPattern>,
    ip_cidr: Vec<IpNet>,
    outbound: String,
}

enum DomainPattern {
    /// `example.com`
    Exact(String),
    /// `+.example.com`：本身和所有子域名
    Suffix(String),
}

impl DomainPattern {
    fn parse(s: &str) -> Self {
        let s = normalize(s);
        match s.strip_prefix("+.") {
            Some(suffix) => DomainPattern::Suffix(suffix.to_string()),
            None => DomainPattern::Exact(s),
        }
    }

    fn matches(&self, domain: &str) -> bool {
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
fn normalize(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

impl Router {
    pub fn new(config: &RouteConfig) -> Self {
        let rules = config
            .rules
            .iter()
            .map(|r| Rule::new(&r.matcher, &r.outbound))
            .collect();
        Router {
            rules,
            final_outbound: config.final_outbound.clone(),
        }
    }

    /// 所有规则用到的出站 tag，加载配置时用来检查有没有写错。
    pub fn outbound_tags(&self) -> impl Iterator<Item = &str> {
        self.rules
            .iter()
            .map(|r| r.outbound.as_str())
            .chain([self.final_outbound.as_str()])
    }

    /// 返回出站 tag。可能会往 `meta.resolved` 里写入解析结果。
    pub async fn route(&self, meta: &mut Metadata, dns: &Dns) -> &str {
        for rule in &self.rules {
            if rule.matches(meta, dns).await {
                return &rule.outbound;
            }
        }
        &self.final_outbound
    }
}

impl Rule {
    fn new(m: &MatchConfig, outbound: &str) -> Self {
        Rule {
            inbound: m.inbound.clone(),
            port: m.port.clone(),
            domain: m.domain.iter().map(|d| DomainPattern::parse(d)).collect(),
            ip_cidr: m.ip_cidr.clone(),
            outbound: outbound.to_string(),
        }
    }

    async fn matches(&self, meta: &mut Metadata, dns: &Dns) -> bool {
        // 先判断不需要解析的条件；任何一个不满足就提前返回，不会触发解析
        if !self.inbound.is_empty() && !self.inbound.contains(&meta.inbound) {
            return false;
        }
        if !self.port.is_empty() && !self.port.contains(&meta.dst.port()) {
            return false;
        }
        if !self.domain.is_empty() {
            let Address::Domain(domain, _) = &meta.dst else {
                return false;
            };
            let domain = normalize(domain);
            if !self.domain.iter().any(|p| p.matches(&domain)) {
                return false;
            }
        }
        // 最后才判断 IP：只有前面的条件都满足，才值得为它解析
        if !self.ip_cidr.is_empty() {
            let Some(ip) = meta.ip(dns).await else {
                return false;
            };
            if !self.ip_cidr.iter().any(|net| net.contains(&ip)) {
                return false;
            }
        }
        true
    }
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
