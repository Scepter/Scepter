import { useMemo, useRef, useState, type ComponentProps } from 'react'
import type { Group, Member } from '../../api/types'
import { cx } from '../../lib/cx'
import {
  available,
  byTag,
  health,
  memberProbe,
  route as routeOf,
  selectedMember,
  sortByDelay,
  typeName,
  type Groups,
  type ProbeTarget,
} from '../../lib/policy'
import { probeKey } from '../../session/commands'
import { isProbing } from '../../session/policy'
import { useStore } from '../../session/store'
import { probe, selectMember } from '../../shared/actions'
import { memberOrder, setMemberOrder, type MemberOrder } from '../../shared/preferences'
import { href, type Route } from '../../shared/router'
import { useFocusRescue } from '../../shared/focus'
import { useRun, useSession } from '../../shared/session'
import { Button } from '../../ui/Button'
import { Empty } from '../../ui/Empty'
import { Icon } from '../../ui/Icon'
import { Select } from '../../ui/Select'
import { Spinner } from '../../ui/Spinner'
import css from './GroupsPage.module.css'
import { HealthButton, HealthMark } from './HealthMark'

export function GroupsPage({ route }: { route: Route & { page: 'groups' } }) {
  const { policy, link } = useSession()
  const { groups, loaded } = useStore(policy)
  const run = useStore(link, (l) => l.run)
  const [showHidden, setShowHidden] = useState(false)
  const index = useMemo(() => byTag(groups), [groups])

  // 窄屏一次只有一栏：换栏时焦点跟过去
  const page = useRef<HTMLDivElement>(null)
  useFocusRescue(route.group, (opened, last) =>
    page.current?.querySelector<HTMLElement>(
      opened !== null ? '[data-back]' : `[data-id="${CSS.escape(last ?? '')}"]`,
    ),
  )

  if (groups.length === 0) {
    // 没读到时先空着：一般一下就到
    if (!loaded || !run) return run === null ? <Empty title="内核没有运行" /> : null
    return <Empty title="配置里没有分组">在配置的 groups 里加上以后，这里可以切换和测试延迟。</Empty>
  }

  const hidden = groups.filter((g) => g.ui?.hidden)
  const shown = groups.filter((g) => showHidden || !g.ui?.hidden || g.id === route.group)
  // 地址里没写时，宽屏右边放第一个；窄屏只有列表（见样式）
  const current = groups.find((g) => g.id === route.group) ?? (route.group === null ? shown[0] : undefined)

  return (
    <div ref={page} className={css.page} data-detail={route.group !== null || undefined}>
      <nav className={css.list} aria-label="分组">
        {shown.map((group) => (
          <GroupRow key={group.id} group={group} groups={index} current={group === current} />
        ))}
        {hidden.length > 0 && (
          <button
            type="button"
            className={css.hidden}
            aria-expanded={showHidden}
            onClick={() => setShowHidden(!showHidden)}
          >
            <Icon name="eye" />
            {showHidden ? '收起隐藏的分组' : `显示隐藏的分组（${hidden.length}）`}
          </button>
        )}
      </nav>
      {current ? (
        <GroupDetail key={current.id} group={current} groups={index} />
      ) : (
        <section className={css.detail}>
          {loaded && <Empty title={route.group === null ? '分组都隐藏了' : `没有分组 ${route.group}`} />}
        </section>
      )}
    </div>
  )
}

function GroupRow({ group, groups, current }: { group: Group; groups: Groups; current: boolean }) {
  const selected = selectedMember(group)
  const count = available(group)
  const path = routeOf(group, groups)
  return (
    <a
      className={css.row}
      data-id={group.id}
      href={href({ page: 'groups', group: group.id })}
      aria-current={current || undefined}
    >
      <span className={css.names}>
        <strong>{group.tag}</strong>
        <small>{path.length > 0 ? path.join(' → ') : typeName(group.type)}</small>
      </span>
      {selected ? (
        <HealthMark health={health(selected, groups)} plain />
      ) : (
        count && <HealthMark health={{ kind: 'available', ...count }} plain />
      )}
    </a>
  )
}

const ORDERS: { value: MemberOrder; label: string }[] = [
  { value: 'config', label: '配置顺序' },
  { value: 'delay', label: '按延迟' },
]

function GroupDetail({ group, groups }: { group: Group; groups: Groups }) {
  const session = useSession()
  const run = useRun()
  const order = useStore(memberOrder)
  const selecting = useStore(session.commands.selecting, (m) => m.get(group.id))
  const asking = useStore(session.commands.probing)
  const through = useStore(
    session.connections,
    (c) => c.active.reduce((n, { chain }) => n + (chain.includes(group.tag) ? 1 : 0), 0),
  )
  const members = order === 'delay' ? sortByDelay(group.members) : group.members
  /** 测试延迟的按钮要的：在测没有、点了做什么。 */
  const probing = (target: ProbeTarget | null) => ({
    busy:
      target !== null &&
      (asking.has(probeKey(target.group.id, target.member?.id ?? null)) ||
        isProbing(target.member ?? target.group)),
    disabled: run === null || target === null,
    onClick: () => {
      if (run && target) void probe(session, run, target)
    },
  })

  return (
    <section className={css.detail} aria-label={group.tag}>
      <header className={css.head}>
        <a data-back className={css.back} href={href({ page: 'groups', group: null })} aria-label="返回分组列表">
          <Icon name="left" />
        </a>
        <h1>{group.tag}</h1>
        <span className={css.type}>{typeName(group.type)}</span>
        <div className={css.tools}>
          <Select label="成员的顺序" options={ORDERS} value={order} onChange={setMemberOrder} />
          <Button look="primary" {...probing({ group, member: null })}>
            测试延迟
          </Button>
        </div>
      </header>
      <ul className={css.members}>
        {members.map((member) => (
          <li key={member.id}>
            <MemberCard
              member={member}
              groups={groups}
              current={member.id === group.selected}
              pending={member.id === selecting}
              probe={probing(memberProbe(group, member, groups))}
              onSelect={
                group.type === 'selector' && run !== null && selecting === undefined
                  ? () => void selectMember(session, run, group, member)
                  : null
              }
              selectable={group.type === 'selector'}
            />
          </li>
        ))}
      </ul>
      {through > 0 && (
        <a
          className={css.through}
          href={href({ page: 'connections', tab: 'active', connection: null, via: group.tag })}
        >
          {through} 条连接正在经过它
          <Icon name="right" />
        </a>
      )}
    </section>
  )
}

interface CardProps {
  member: Member
  groups: Groups
  current: boolean
  pending: boolean
  probe: Omit<ComponentProps<typeof HealthButton>, 'health' | 'label'>
  /** 手动选择的分组才能点。 */
  selectable: boolean
  /** 现在不能切（断线、上一次还没完）是 null。 */
  onSelect: (() => void) | null
}

function MemberCard({ member, groups, current, pending, probe, selectable, onSelect }: CardProps) {
  const name = (
    <>
      <span title={member.tag}>{member.tag}</span>
      {pending ? (
        <span className={css.mark}>
          <Spinner label="正在切换" />
        </span>
      ) : (
        current && (
          <span className={css.mark} role="img" aria-label="正在用">
            <Icon name="check" size={14} />
          </span>
        )
      )}
    </>
  )
  return (
    <div className={cx(css.card, selectable && css.selectable, current && css.current)}>
      {selectable ? (
        // 点整张卡片都是选它（样式里铺满），延迟那一块盖在上面，单独点
        <button
          type="button"
          className={cx(css.name, css.select)}
          aria-pressed={current}
          aria-disabled={onSelect === null || undefined}
          onClick={() => {
            if (!current) onSelect?.()
          }}
        >
          {name}
        </button>
      ) : (
        <span className={css.name}>{name}</span>
      )}
      <span className={css.facts}>
        <span className={css.protocol}>{groups.has(member.tag) ? typeName(member.type) : member.type}</span>
        <HealthButton {...probe} health={health(member, groups)} label={`测试 ${member.tag} 的延迟`} />
      </span>
    </div>
  )
}
