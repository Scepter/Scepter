import type { Connection } from '../api/types'

/** `host:port` 里的端口，带冒号；没有是空的。IPv6 写成 `[::1]:443`。 */
function portOf(address: string): string {
  const colon = address.lastIndexOf(':')
  return colon >= 0 && /^\d+$/.test(address.slice(colon + 1)) ? address.slice(colon) : ''
}

/** 给人看的目标：知道域名就写域名。 */
export function target({ domain, destination, network }: Connection): string {
  if (domain === null) return destination
  // ICMP 没有端口，`2001:db8::1` 的最后一段不是端口
  return network === 'icmp' ? domain : domain + portOf(destination)
}

/** 最后真正出去的节点。还没路由完是 null。 */
export function outbound({ chain }: Connection): string | null {
  return chain.at(-1) ?? null
}

const SOURCES: Record<string, string> = {
  'fake-ip': '由假 IP 换回',
  hint: '由之前的 DNS 应答推测',
  tls: '从 TLS 握手读出',
  http: '从 HTTP 请求读出',
  quic: '从 QUIC 握手读出',
}

export function domainSource(source: string): string {
  return SOURCES[source] ?? source
}

const REASONS: Record<string, string> = {
  done: '正常结束',
  error: '出错',
  closed: '手动断开',
  idle: '空闲超时',
  'network-changed': '网络切换',
  reloaded: '配置重载',
  stopped: '内核停止',
  rejected: '规则拒绝',
}

export function reasonName(reason: string): string {
  return REASONS[reason] ?? reason
}

/** 搜索：空格分开的每个词都要在某一项里。 */
export function matches(connection: Connection, words: string[]): boolean {
  if (words.length === 0) return true
  const text = [
    connection.destination,
    connection.domain,
    connection.override,
    connection.source,
    connection.inbound,
    connection.network,
    connection.rule,
    ...connection.chain,
    ...connection.via,
  ]
    .join('\n')
    .toLowerCase()
  return words.every((word) => text.includes(word))
}

export function words(query: string): string[] {
  return query.toLowerCase().split(/\s+/).filter(Boolean)
}
