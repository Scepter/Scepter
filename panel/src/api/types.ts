// Control API v1 的类型。契约在 docs/control-api/v1.openapi.yaml。
//
// 枚举一律写成 `Known<...>`：以后可以加新值，不认识的要能原样显示。

type Known<T extends string> = T | (string & {})

/** 十进制的无符号 64 位整数，可能超过 2^53。 */
export type Decimal = string

export type ModeName = 'rule' | 'global' | 'direct'
export type LogLevel = 'error' | 'warn' | 'info' | 'debug' | 'trace'
export type Topic = 'mode' | 'groups' | 'rule-sets' | 'traffic' | 'connections' | 'logs'

export interface Problem {
  status: number
  code: string
  title: string
  detail: string
}

export interface Runtime {
  api_version: string
  scepter_version: string
  process_id: string
  run_id: string | null
  started_at: number | null
  uptime_ms: number | null
  features: string[]
}

export interface Mode {
  run_id: string
  mode: Known<ModeName>
  global_target: string
  direct_target: string
}

/** 这一次切换保存了没有。切换本身已经生效。 */
export interface Persistence {
  status: Known<'saved' | 'failed' | 'disabled'>
  error: string | null
}

export interface ModeChanged extends Mode {
  persistence: Persistence
}

export interface Group {
  id: string
  tag: string
  type: Known<'selector' | 'url-test' | 'fallback' | 'load-balance'>
  /** 现在用的直接成员的 `id`。load-balance 是 `null`。 */
  selected: string | null
  members: Member[]
  probe: Probe
  ui: { hidden: boolean } | null
}

export interface Member {
  id: string
  tag: string
  type: string
  /** 在这个分组看来的健康状态。 */
  state: Known<'up' | 'down' | 'unknown'>
  delay_ms: number | null
  error: string | null
  /** 单独测这个成员的进度。这次运行里没单独测过是 `null`；没有这个字段的内核（1.1 之前）不能单独测。 */
  probe?: Probe | null
}

export interface Probe {
  requested: Decimal
  completed: Decimal
  last_result: Known<'completed' | 'interrupted'> | null
}

export interface GroupReply {
  run_id: string
  group: Group
}

export interface GroupChanged extends GroupReply {
  persistence: Persistence
}

/** 一份远程规则集。时间是 Unix 毫秒。 */
export interface RuleSet {
  id: string
  tag: string
  /** 去掉了查询串。 */
  url: string
  detour: string | null
  interval_seconds: number
  /** 还没下载过是 `null`。 */
  size_bytes: number | null
  entries: number | null
  /** 上次确认内容是最新的时间。 */
  checked_at: number | null
  next_update_at: number | null
  updating: boolean
  /** 上一次更新失败的原因。失败时原来的内容照样在用。 */
  error: string | null
}

export interface Connection {
  id: string
  network: Known<'tcp' | 'udp' | 'icmp'>
  inbound: string
  source: string
  destination: string
  echo_id: number | null
  domain: string | null
  domain_source: Known<'fake-ip' | 'hint' | 'tls' | 'http' | 'quic'> | null
  override: string | null
  resolved: { ips: string[]; server: string } | null
  rule: string | null
  /** 分组从外到内，最后是节点。 */
  chain: string[]
  via: string[]
  upload: Decimal
  /** `null` 是没法按这条连接算，不是 0。 */
  download: Decimal | null
  started_at: number
  phase: Known<'connecting' | 'active' | 'closed'>
  ended_at: number | null
  reason: Known<
    | 'done'
    | 'error'
    | 'closed'
    | 'idle'
    | 'network-changed'
    | 'reloaded'
    | 'stopped'
    | 'rejected'
  > | null
  error: string | null
}

export interface ConnectionPage {
  run_id: string
  reset: boolean
  connections: Connection[]
  next: string
  more: boolean
  gap: boolean
  sampled_ms: number
}

export interface Counters {
  run_id: string
  sampled_ms: number
  counters: { id: string; upload: Decimal; download: Decimal | null }[]
  inactive: string[]
}

export interface Traffic {
  run_id: string
  reset: boolean
  /** 覆盖的秒是 `[from, to)`。 */
  from: number
  to: number
  /** `[秒号, 上行字节, 下行字节]`，没列出来的是 0。 */
  buckets: [number, number, number][]
  next: string
  sampled_ms: number | null
  upload: Decimal
  download: Decimal
  connections: number
}

export interface Stats {
  run_id: string
  uptime_ms: number
  upload: Decimal
  download: Decimal
  tasks: number
  tcp_connections: number
  udp_mappings: number
  udp_flows: number
  udp_channels: number
  udp_buffer_bytes: number
  dns_inflight: number
  dns_cache_entries: number
  fake_ip_entries: number
  reverse_mapping_entries: number
  counters: Record<string, Decimal>
}

export interface LogRecord {
  seq: Decimal
  time_at: number
  level: LogLevel
  message: string
}

export interface LogPage {
  process_id: string
  reset: boolean
  records: LogRecord[]
  next: string
  more: boolean
  gap: boolean
}

export interface Hello {
  api_version: string
  process_id: string
  run_id: string | null
  topics: string[]
}
