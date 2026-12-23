import Link from 'next/link'
import { Logo } from '../logo'
import styles from './home.module.css'

const REPO = 'https://github.com/Scepter/Scepter'

const COPY = {
  zh: {
    tagline: '用 Rust 编写的网络代理内核',
    intro:
      '按规则分流 TCP 与 UDP 流量，内置 TUN 透明代理、按用途分流的 DNS 和常用代理协议，可以运行在 iOS 的 Packet Tunnel 扩展中。',
    start: '开始阅读',
    source: '查看源码',
    features: [
      {
        title: '代理协议',
        body: 'Trojan、VLESS、Hysteria 2、WireGuard、SOCKS5 出站，可叠加 TLS 与 WebSocket 传输。'
      },
      {
        title: 'TUN 透明代理',
        body: '接管系统流量：TCP 交给系统协议栈，UDP 直接解析转发，原始包不进入路由。'
      },
      {
        title: 'DNS 分流',
        body: '客户端查询、路由判断、直连、连接节点四种用途分别配置解析方式，支持 Fake-IP。'
      },
      {
        title: '规则路由',
        body: '按域名、IP 和规则集匹配出站，配合 TLS、HTTP、QUIC 嗅探还原目标域名。'
      },
      {
        title: '策略分组',
        body: 'selector 手动选择节点，url-test 定期测速自动选优。'
      },
      {
        title: 'Full-cone UDP',
        body: '同一来源经同一出站共用对外地址（EIM + EIF），游戏和 P2P 应用可以直接使用。'
      }
    ]
  },
  en: {
    tagline: 'A network proxy core written in Rust',
    intro:
      'Rule-based routing for TCP and UDP traffic, with a built-in TUN transparent proxy, purpose-aware DNS and common proxy protocols. Runs inside an iOS Packet Tunnel extension.',
    start: 'Read the docs',
    source: 'View source',
    features: [
      {
        title: 'Proxy protocols',
        body: 'Trojan, VLESS, Hysteria 2, WireGuard and SOCKS5 outbounds, with optional TLS and WebSocket transports.'
      },
      {
        title: 'TUN transparent proxy',
        body: 'Captures system traffic: TCP goes through the OS stack, UDP is parsed and forwarded directly.'
      },
      {
        title: 'Purpose-aware DNS',
        body: 'Separate resolvers for client queries, routing, direct dials and node addresses, with Fake-IP support.'
      },
      {
        title: 'Rule-based routing',
        body: 'Match outbounds by domain, IP and rule sets; TLS, HTTP and QUIC sniffing recovers the target domain.'
      },
      {
        title: 'Policy groups',
        body: 'Pick nodes by hand with selector, or let url-test measure latency and choose for you.'
      },
      {
        title: 'Full-cone UDP',
        body: 'Flows from one source through one outbound share an external address (EIM + EIF), so games and P2P apps just work.'
      }
    ]
  }
}

export function Home({ lang }) {
  const t = COPY[lang] ?? COPY.en
  return (
    <div className={styles.home}>
      <section className={styles.hero}>
        <Logo size={96} className={styles.logo} />
        <h1 className={styles.title}>Scepter</h1>
        <p className={styles.tagline}>{t.tagline}</p>
        <p className={styles.intro}>{t.intro}</p>
        <div className={styles.actions}>
          <Link className={styles.primary} href={`/${lang}/docs`}>
            {t.start}
          </Link>
          <a className={styles.secondary} href={REPO} target="_blank" rel="noreferrer">
            {t.source}
          </a>
        </div>
      </section>
      <section className={styles.features}>
        {t.features.map(f => (
          <div key={f.title} className={styles.feature}>
            <h3>{f.title}</h3>
            <p>{f.body}</p>
          </div>
        ))}
      </section>
    </div>
  )
}
