import type { RuleSet } from '../../api/types'
import { UNKNOWN, ago, bytes, count, dateTime, interval } from '../../lib/format'
import { useStore } from '../../session/store'
import { updateRuleSets } from '../../shared/actions'
import { useNow } from '../../shared/clock'
import { useRun, useSession } from '../../shared/session'
import { Button, IconButton } from '../../ui/Button'
import { Empty } from '../../ui/Empty'
import { Icon } from '../../ui/Icon'
import { Spinner } from '../../ui/Spinner'
import css from './RuleSetsPage.module.css'

export function RuleSetsPage() {
  const session = useSession()
  const stopped = useStore(session.link, (l) => l.run === null)
  const supported = useStore(session.runtime, (r) => r.features.includes('rule-sets'))
  const sets = useStore(session.ruleSets)
  const requesting = useStore(session.commands.updatingRuleSets)
  const run = useRun()
  if (stopped) return <Empty title="内核没有运行" />
  if (!supported) return <Empty title="这个内核不能管理规则集" />
  if (sets === null) return null
  if (sets.length === 0) {
    return <Empty title="没有远程规则集">配置的 rule-sets 里写了 url 的会列在这里。</Empty>
  }
  const busy = (set: RuleSet) => set.updating || requesting.has(set.id)
  return (
    <div className={css.page}>
      <header className={css.bar}>
        <p>更新后新的连接马上使用，已有的连接不受影响。</p>
        <Button
          busy={sets.every(busy)}
          disabled={run === null}
          onClick={() => run && void updateRuleSets(session, run, sets)}
        >
          全部更新
        </Button>
      </header>
      <ul className={css.list}>
        {sets.map((set) => (
          <Row
            key={set.id}
            set={set}
            busy={busy(set)}
            onUpdate={run === null ? null : () => void updateRuleSets(session, run, [set])}
          />
        ))}
      </ul>
    </div>
  )
}

function Row({ set, busy, onUpdate }: { set: RuleSet; busy: boolean; onUpdate: (() => void) | null }) {
  const now = useNow()
  const { checked_at: checked, next_update_at: next } = set
  return (
    <li className={css.row}>
      <div className={css.name}>
        <strong>{set.tag}</strong>
        <span className={css.url} title={set.url}>
          {set.url}
        </span>
      </div>
      <dl className={css.facts}>
        <div>
          <dt>条目</dt>
          <dd>{set.entries === null ? UNKNOWN : count(set.entries)}</dd>
        </div>
        <div>
          <dt>大小</dt>
          <dd>{set.size_bytes === null ? UNKNOWN : bytes(set.size_bytes)}</dd>
        </div>
        <div>
          <dt>上次更新</dt>
          <dd title={checked === null ? undefined : dateTime(checked)}>
            {checked === null ? UNKNOWN : ago(now - checked)}
          </dd>
        </div>
        <div>
          <dt>自动更新</dt>
          <dd title={next === null ? undefined : `下次 ${dateTime(next)}`}>
            {`每 ${interval(set.interval_seconds)}`}
          </dd>
        </div>
        <div>
          <dt>下载经过</dt>
          <dd>{set.detour ?? '直连'}</dd>
        </div>
      </dl>
      <div className={css.action}>
        {busy ? (
          <span role="status" aria-label={`正在更新 ${set.tag}`}>
            <Spinner />
          </span>
        ) : (
          <IconButton
            label={`更新 ${set.tag}`}
            disabled={onUpdate === null}
            onClick={() => onUpdate?.()}
          >
            <Icon name="refresh" />
          </IconButton>
        )}
      </div>
      {set.error !== null && (
        <p className={css.error}>
          更新失败，还在用原来的内容：{set.error}
          {next !== null && `。${dateTime(next)} 自动重试`}
        </p>
      )}
    </li>
  )
}
