import type { Connection } from '../../api/types'
import { cx } from '../../lib/cx'
import { outbound, reasonName, target } from '../../lib/connection'
import { UNKNOWN, bytes, duration, rate } from '../../lib/format'
import type { RatesStore } from '../../session/rates'
import { useStore } from '../../session/store'
import { useNow } from '../../shared/clock'
import { useSession } from '../../shared/session'
import css from './ConnectionsPage.module.css'

interface Props {
  connection: Connection
  rates: RatesStore
  current: boolean
  onOpen: (connection: Connection) => void
}

export function ConnectionRow({ connection: c, rates, current, onOpen }: Props) {
  const session = useSession()
  const closing = useStore(session.commands.closing, (s) => s.has(c.id))
  const reading = useStore(rates, (r) => r.get(c.id))
  const closed = c.phase === 'closed'
  const groups = c.chain.slice(0, -1).join(' → ')
  return (
    <button
      type="button"
      className={cx(css.row, closed && css.ended, closing && css.closing)}
      data-id={c.id}
      aria-current={current || undefined}
      onClick={() => onOpen(c)}
    >
      <span className={css.network}>{c.network.toUpperCase()}</span>
      <span className={css.two}>
        <strong className="mono">{target(c)}</strong>
        <small className={cx('mono', css.rule)}>{c.rule ?? UNKNOWN}</small>
        <small className={css.chain}>{c.chain.join(' → ') || UNKNOWN}</small>
      </span>
      <span className={cx(css.two, css.outbound)}>
        <strong>{outbound(c) ?? UNKNOWN}</strong>
        <small>{closing ? '正在断开' : c.phase === 'connecting' ? '正在连接' : groups}</small>
      </span>
      <span className={css.number}>
        <Direction name="下行" mark="↓" />
        {closed ? (c.download === null ? UNKNOWN : bytes(c.download)) : rate(reading?.downloadRate ?? null)}
      </span>
      <span className={css.number}>
        <Direction name="上行" mark="↑" />
        {closed ? bytes(c.upload) : rate(reading?.uploadRate ?? null)}
      </span>
      <span className={css.time}>
        {closed ? duration((c.ended_at ?? c.started_at) - c.started_at) : <Age since={c.started_at} />}
        {closed && c.reason !== null && c.reason !== 'done' && (
          <small className={c.reason === 'error' ? css.bad : undefined}>{reasonName(c.reason)}</small>
        )}
      </span>
    </button>
  )
}

/** 表头给看得见的人；读屏要每个数字自己说，窄屏没有表头，用箭头。 */
function Direction({ name, mark }: { name: string; mark: string }) {
  return (
    <>
      <span className="visually-hidden">{name}</span>
      <span className={css.mark} aria-hidden="true">
        {mark}
      </span>
    </>
  )
}

/** 开了多久，每秒自己走。 */
export function Age({ since }: { since: number }) {
  return duration(useNow() - since)
}
