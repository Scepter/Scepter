import { useEffect, useState, type ReactNode } from 'react'
import type { Decimal, Stats } from '../../api/types'
import { cx } from '../../lib/cx'
import { UNKNOWN, bytes, bytesParts, count, dateTime, duration } from '../../lib/format'
import { useStore } from '../../session/store'
import { useNow } from '../../shared/clock'
import { useSession } from '../../shared/session'
import { Empty } from '../../ui/Empty'
import css from './DiagnosticsPage.module.css'
import { TrafficChart } from './TrafficChart'

const INTERVAL = 5000

/** 资源占用不在事件流里，只在看着这一页时问。换了运行从头来。 */
function useStats(): { stats: Stats; first: Stats } | null {
  const session = useSession()
  const run = useStore(session.link, (l) => l.run)
  const online = useStore(session.link, (l) => l.state === 'online')
  const [state, setState] = useState<{ stats: Stats; first: Stats } | null>(null)
  useEffect(() => {
    if (!run || !online) return
    const stop = new AbortController()
    async function poll() {
      while (!stop.signal.aborted) {
        if (!document.hidden) {
          try {
            const stats = await session.client.stats(run!, stop.signal)
            setState((last) => ({ stats, first: last?.first.run_id === stats.run_id ? last.first : stats }))
          } catch {
            // 下一次再问；断线由事件流发现
          }
        }
        await new Promise((resolve) => setTimeout(resolve, INTERVAL))
      }
    }
    void poll()
    return () => stop.abort()
  }, [session, run, online])
  return state !== null && state.stats.run_id === run ? state : null
}

export function DiagnosticsPage() {
  const session = useSession()
  const run = useStore(session.link, (l) => l.run)
  if (run === null) return <Empty title="内核没有运行" />
  return (
    <div className={css.page}>
      <TrafficCard />
      <Details />
    </div>
  )
}

function TrafficCard() {
  const { traffic, link } = useSession()
  const state = useStore(traffic)
  const online = useStore(link, (l) => l.state === 'online')
  const now = (values: number[] | undefined) => (online ? (values?.at(-1) ?? null) : null)
  return (
    <section className={css.card} aria-label="流量">
      <div className={css.figures}>
        <Speed name="下行" tone={css.download} value={now(state?.download)} />
        <Speed name="上行" tone={css.upload} value={now(state?.upload)} />
        <Total name="共下行">{state ? bytes(state.downloadTotal) : UNKNOWN}</Total>
        <Total name="共上行">{state ? bytes(state.uploadTotal) : UNKNOWN}</Total>
        <Total name="连接">{state ? count(state.connections) : UNKNOWN}</Total>
      </div>
      {state && <TrafficChart traffic={state} />}
    </section>
  )
}

function Speed({ name, tone, value }: { name: string; tone: string; value: number | null }) {
  const [number, unit] = value === null ? [UNKNOWN, ''] : bytesParts(value)
  return (
    <div className={css.speed}>
      <small>
        <i className={tone} />
        {name}
      </small>
      <strong>{number}</strong>
      {unit && <span>{unit}/s</span>}
    </div>
  )
}

function Total({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className={css.total}>
      <small>{name}</small>
      <strong>{children}</strong>
    </div>
  )
}

function Details() {
  const session = useSession()
  const runtime = useStore(session.runtime)
  const run = useStore(session.link, (l) => l.run)
  const loaded = useStats()
  const stats = loaded?.stats
  const n = (value: number | undefined) => (value === undefined ? UNKNOWN : count(value))
  return (
    <>
      <div className={css.columns}>
        <Table title="运行">
          <Row name="已运行">
            {stats ? <Uptime key={stats.uptime_ms} ms={stats.uptime_ms} /> : UNKNOWN}
          </Row>
          {runtime.run_id === run && runtime.started_at !== null && (
            <Row name="启动时间">{dateTime(runtime.started_at)}</Row>
          )}
          <Row name="内核版本">{runtime.scepter_version}</Row>
          <Row name="接口版本">{runtime.api_version}</Row>
          <Row name="运行标识">{run ?? UNKNOWN}</Row>
          <Row name="异步任务">{n(stats?.tasks)}</Row>
        </Table>
        <Table title="连接">
          <Row name="TCP 连接">{n(stats?.tcp_connections)}</Row>
          <Row name="UDP 流">{n(stats?.udp_flows)}</Row>
          <Row name="UDP 映射">{n(stats?.udp_mappings)}</Row>
          <Row name="UDP 通道">{n(stats?.udp_channels)}</Row>
          <Row name="UDP 待发送">{stats ? bytes(stats.udp_buffer_bytes) : UNKNOWN}</Row>
        </Table>
        <Table title="DNS">
          <Row name="进行中的查询">{n(stats?.dns_inflight)}</Row>
          <Row name="缓存">{n(stats?.dns_cache_entries)}</Row>
          <Row name="假 IP">{n(stats?.fake_ip_entries)}</Row>
          <Row name="反查记录">{n(stats?.reverse_mapping_entries)}</Row>
        </Table>
      </div>
      {loaded && <Counters {...loaded} />}
    </>
  )
}

/** 从读到的那一刻起自己走。 */
function Uptime({ ms }: { ms: number }) {
  const [readAt] = useState(Date.now)
  return duration(ms + Math.max(0, useNow() - readAt))
}

function Table({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className={css.card}>
      <h2>{title}</h2>
      <dl className={css.rows}>{children}</dl>
    </section>
  )
}

function Row({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div>
      <dt>{name}</dt>
      <dd>{children}</dd>
    </div>
  )
}

function Counters({ stats, first }: { stats: Stats; first: Stats }) {
  const names = Object.keys(stats.counters).sort()
  if (names.length === 0) return null
  return (
    <section className={css.card}>
      <h2>内部计数</h2>
      <p className={css.hint}>排查问题用的，名字随内核版本变。</p>
      <table className={css.counters}>
        <thead>
          <tr>
            <th scope="col">名字</th>
            <th scope="col">这次运行</th>
            <th scope="col">打开页面后</th>
          </tr>
        </thead>
        <tbody>
          {names.map((name) => {
            const total = stats.counters[name]
            const added = difference(total, first.counters[name])
            return (
              <tr key={name}>
                <th scope="row">{name}</th>
                <td className={cx(total === '0' && css.zero)}>{count(total)}</td>
                <td className={cx(added === 0n && css.zero)}>
                  {added > 0n ? `+${count(String(added))}` : '0'}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </section>
  )
}

function difference(now: Decimal, then: Decimal | undefined): bigint {
  return then === undefined ? 0n : BigInt(now) - BigInt(then)
}
