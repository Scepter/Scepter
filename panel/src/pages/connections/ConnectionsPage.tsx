import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import type { Connection } from '../../api/types'
import { matches, words } from '../../lib/connection'
import { RatesStore } from '../../session/rates'
import { useStore } from '../../session/store'
import { closeAll } from '../../shared/actions'
import { navigate, type Route } from '../../shared/router'
import { useFocusRescue } from '../../shared/focus'
import { useRun, useSession } from '../../shared/session'
import { Button } from '../../ui/Button'
import { Confirm } from '../../ui/Confirm'
import { Empty } from '../../ui/Empty'
import { Icon } from '../../ui/Icon'
import { SearchField } from '../../ui/SearchField'
import { Tabs } from '../../ui/Tabs'
import { VirtualList } from '../../ui/VirtualList'
import { ConnectionDetail } from './ConnectionDetail'
import { ConnectionRow } from './ConnectionRow'
import css from './ConnectionsPage.module.css'

const ROW = 52
const key = (c: Connection) => c.id

export function ConnectionsPage({ route }: { route: Route & { page: 'connections' } }) {
  const session = useSession()
  const { active, closed, gap, loaded } = useStore(session.connections)
  const stopped = useStore(session.link, (l) => l.run === null)
  const run = useRun()
  const [query, setQuery] = useState('')
  const search = useDeferredValue(query)
  const { tab, via } = route

  const rows = useMemo(() => {
    const parts = words(search)
    return (tab === 'active' ? active : closed).filter(
      (c) => (via === null || c.chain.includes(via)) && matches(c, parts),
    )
  }, [tab, active, closed, via, search])

  // 打开详情的那条可能已经关了，也可能不在筛选出来的里面
  const detail = useMemo(
    () =>
      route.connection === null
        ? null
        : (active.find((c) => c.id === route.connection) ??
          closed.find((c) => c.id === route.connection) ??
          null),
    [route.connection, active, closed],
  )

  const [rates] = useState(() => new RatesStore())
  const page = useRef<HTMLDivElement>(null)
  const listed = useRef<Connection[]>([])
  const onVisible = useCallback((items: Connection[]) => void (listed.current = items), [])
  const detailed = useRef<Connection | null>(null)
  useEffect(() => void (detailed.current = detail), [detail])
  useEffect(() => {
    if (run === null) return
    const stop = new AbortController()
    const visible = () => {
      // 窄屏详情盖着列表时，列表还在排版，但看不见
      const list = page.current?.firstElementChild
      const covered = !list?.checkVisibility({ visibilityProperty: true })
      return [...(covered ? [] : listed.current), ...(detailed.current ? [detailed.current] : [])]
    }
    void rates.run(session.client, run, visible, stop.signal)
    return () => stop.abort()
  }, [rates, session, run])

  // 窄屏详情盖住列表：打开时焦点进详情，回来时回到那一行
  useFocusRescue(route.connection, (opened, last) =>
    page.current?.querySelector<HTMLElement>(
      opened !== null ? 'aside button' : `[data-id="${CSS.escape(last ?? '')}"]`,
    ) ??
    // 那一行已经关了、滚走了
    page.current?.querySelector<HTMLElement>('[role=tab][aria-selected=true]'),
  )

  const filtered = via !== null || search.trim() !== ''
  const list = { ...route, connection: null }
  // 已经开着详情时换一条不在历史里留一步：后退一次就回到列表
  const open = (c: Connection) =>
    navigate({ ...route, connection: c.id }, { replace: route.connection !== null })

  return (
    <div ref={page} className={css.page} data-detail={route.connection !== null || undefined}>
      <Tabs
        label="连接"
        value={tab}
        tabs={[
          { value: 'active', label: '活跃', count: active.length },
          { value: 'closed', label: '已关闭', count: closed.length },
        ]}
        onChange={(next) => navigate({ ...list, tab: next })}
        tools={
          <div className={css.tools}>
            {via !== null && (
              <button
                type="button"
                className={css.chip}
                aria-label={`不再只看经过 ${via} 的`}
                onClick={() => navigate({ ...route, via: null })}
              >
                <span>经过 {via}</span>
                <Icon name="x" size={12} />
              </button>
            )}
            <SearchField label="搜索目标、规则、出站、来源" value={query} onChange={setQuery} />
            {tab === 'active' && (
              <Confirm
                // 换了运行、断线时收起来：说的已经不是现在的这些连接
                key={run}
                trigger={
                  <Button look="danger" disabled={run === null || active.length === 0}>
                    断开全部
                  </Button>
                }
                title={loaded ? `断开全部 ${active.length} 条活跃连接？` : '断开全部活跃连接？'}
                action="断开全部"
                onConfirm={() => {
                  if (run) void closeAll(session, run)
                }}
              >
                正在进行的下载、通话会中断。
                {filtered && '包括现在没有列出来的，不只是筛选出来的这些。'}
              </Confirm>
            )}
          </div>
        }
      >
        <div className={css.head} aria-hidden="true">
          <span>协议</span>
          <span>目标 / 规则</span>
          <span className={css.outbound}>出站</span>
          <span className={css.number}>{tab === 'active' ? '下行' : '共下行'}</span>
          <span className={css.number}>{tab === 'active' ? '上行' : '共上行'}</span>
          <span className={css.time}>时长</span>
        </div>
        {rows.length > 0 ? (
          <VirtualList
            // 换了筛选从头看
            key={`${tab}/${via}/${search}`}
            label={tab === 'active' ? '活跃的连接' : '已关闭的连接'}
            items={rows}
            rowHeight={ROW}
            itemKey={key}
            onVisible={onVisible}
            render={(c) => (
              <ConnectionRow
                connection={c}
                rates={rates}
                current={c.id === route.connection}
                onOpen={open}
              />
            )}
          />
        ) : (
          (loaded || stopped) && (
            <Empty
              title={
                stopped
                  ? '内核没有运行'
                  : filtered
                    ? '没有符合的连接'
                    : tab === 'active'
                      ? '现在没有连接'
                      : '还没有关闭的连接'
              }
            />
          )
        )}
        {tab === 'closed' && gap && rows.length > 0 && (
          <p className={css.gap}>内核只留最近关闭的一部分，更早的已经没有了。</p>
        )}
      </Tabs>
      {route.connection !== null && (
        <ConnectionDetail
          key={route.connection}
          connection={detail}
          loaded={loaded}
          rates={rates}
          onClose={() => navigate(list)}
        />
      )}
    </div>
  )
}
