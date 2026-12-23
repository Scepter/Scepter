import type { ReactNode } from 'react'
import type { Connection } from '../../api/types'
import { cx } from '../../lib/cx'
import { domainSource, reasonName, target } from '../../lib/connection'
import { UNKNOWN, bytes, dateTime, duration, rate } from '../../lib/format'
import type { RatesStore } from '../../session/rates'
import { useStore } from '../../session/store'
import { closeConnections } from '../../shared/actions'
import { useRun, useSession } from '../../shared/session'
import { Button, IconButton } from '../../ui/Button'
import { Empty } from '../../ui/Empty'
import { Icon } from '../../ui/Icon'
import { Age } from './ConnectionRow'
import css from './ConnectionDetail.module.css'

interface Props {
  /** null 是手上没有这条：地址是旧的，或者记录已经被挤掉了。 */
  connection: Connection | null
  loaded: boolean
  rates: RatesStore
  onClose: () => void
}

export function ConnectionDetail({ connection: c, loaded, rates, onClose }: Props) {
  return (
    <aside className={css.root} aria-label="连接详情">
      <header className={css.head}>
        <IconButton className={css.back} label="返回列表" onClick={onClose}>
          <Icon name="left" />
        </IconButton>
        <h2 className="mono">{c ? target(c) : '连接'}</h2>
        <IconButton className={css.close} label="关闭详情" onClick={onClose}>
          <Icon name="x" />
        </IconButton>
      </header>
      {c ? (
        <Content connection={c} rates={rates} />
      ) : (
        loaded && <Empty title="没有这条连接的记录">它可能属于上一次运行，或者关闭得太久了。</Empty>
      )}
    </aside>
  )
}

function Content({ connection: c, rates }: { connection: Connection; rates: RatesStore }) {
  const session = useSession()
  const run = useRun()
  const closing = useStore(session.commands.closing, (s) => s.has(c.id))
  const reading = useStore(rates, (r) => r.get(c.id))
  const closed = c.phase === 'closed'
  // 关闭记录里的是最终的数；活跃时行上的是上次变化时的，读数更新
  const upload = closed ? c.upload : (reading?.upload ?? c.upload)
  const download = closed ? c.download : (reading ? reading.download : c.download)

  return (
    <>
      <div className={css.body}>
        <ol className={css.path}>
          <Step title="来源" value={c.source}>
            {c.network.toUpperCase()}，从 {c.inbound} 进来
            {c.echo_id !== null && `，Echo ID ${c.echo_id}`}
          </Step>
          <Step title="目标" value={c.destination}>
            {c.domain !== null && (
              <>
                {c.domain}
                {c.domain_source !== null && `（${domainSource(c.domain_source)}）`}
              </>
            )}
          </Step>
          {c.override !== null && <Step title="改写为" value={c.override} />}
          {c.resolved && (
            <Step title="路由时解析" value={c.resolved.ips.join('\n') || UNKNOWN}>
              由 {c.resolved.server} 回答
            </Step>
          )}
          <Step title="命中规则" value={c.rule ?? UNKNOWN} />
          <Step title="出站" value={c.chain.join(' → ') || UNKNOWN} last={c.via.length === 0} />
          {c.via.length > 0 && <Step title="经过" value={c.via.join(' → ')} last />}
        </ol>

        {c.error !== null && <p className={css.error}>{c.error}</p>}

        <dl className={css.facts}>
          {!closed && (
            <>
              <Fact name="下行">{rate(reading?.downloadRate ?? null)}</Fact>
              <Fact name="上行">{rate(reading?.uploadRate ?? null)}</Fact>
            </>
          )}
          <Fact name="共下行">{download === null ? UNKNOWN : bytes(download)}</Fact>
          <Fact name="共上行">{bytes(upload)}</Fact>
          <Fact name="开始">{dateTime(c.started_at)}</Fact>
          {closed && c.ended_at !== null && <Fact name="结束">{dateTime(c.ended_at)}</Fact>}
          <Fact name="时长">
            {closed ? duration((c.ended_at ?? c.started_at) - c.started_at) : <Age since={c.started_at} />}
          </Fact>
          {c.reason !== null && <Fact name="结束原因">{reasonName(c.reason)}</Fact>}
        </dl>
      </div>
      {!closed && (
        <footer className={css.foot}>
          <Button
            look="danger"
            busy={closing}
            disabled={run === null}
            onClick={() => {
              if (run) void closeConnections(session, run, [c.id])
            }}
          >
            {closing ? '正在断开' : '断开这条连接'}
          </Button>
        </footer>
      )}
    </>
  )
}

function Step(props: { title: string; value: string; last?: boolean; children?: ReactNode }) {
  return (
    <li className={cx(css.step, props.last && css.last)}>
      <small>{props.title}</small>
      <strong className="mono">{props.value}</strong>
      {props.children && <span>{props.children}</span>}
    </li>
  )
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <dt>{name}</dt>
      <dd className="mono">{children}</dd>
    </>
  )
}
