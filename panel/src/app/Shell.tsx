import { Popover } from '@base-ui/react/popover'
import type { ReactNode } from 'react'
import type { ModeName } from '../api/types'
import { ConnectionsPage } from '../pages/connections/ConnectionsPage'
import { GroupsPage } from '../pages/groups/GroupsPage'
import { DiagnosticsPage } from '../pages/diagnostics/DiagnosticsPage'
import { RuleSetsPage } from '../pages/rule-sets/RuleSetsPage'
import { LogsPage } from '../pages/logs/LogsPage'
import { UNKNOWN, clock, rate } from '../lib/format'
import { cx } from '../lib/cx'
import { MODES, setMode } from '../shared/actions'
import { setTheme, theme, type Theme } from '../shared/preferences'
import { href, useRoute, type Page, type Route } from '../shared/router'
import { useRun, useSession } from '../shared/session'
import type { TrafficState } from '../session/traffic'
import { useStore } from '../session/store'
import { Button } from '../ui/Button'
import { Icon, type IconName } from '../ui/Icon'
import { Logo } from '../ui/Logo'
import { Segmented } from '../ui/Segmented'
import { Select } from '../ui/Select'
import css from './Shell.module.css'

const NAV: { page: Page; label: string; icon: IconName; to: Route }[] = [
  { page: 'groups', label: '策略', icon: 'route', to: { page: 'groups', group: null } },
  {
    page: 'connections',
    label: '连接',
    icon: 'connections',
    to: { page: 'connections', tab: 'active', connection: null, via: null },
  },
  { page: 'rule-sets', label: '规则集', icon: 'layers', to: { page: 'rule-sets' } },
  { page: 'logs', label: '日志', icon: 'logs', to: { page: 'logs' } },
  { page: 'diagnostics', label: '诊断', icon: 'gauge', to: { page: 'diagnostics' } },
]

export function Shell({ onSignOut }: { onSignOut: () => void }) {
  const route = useRoute()
  return (
    <div className={css.shell}>
      <header className={css.bar}>
        <a className={css.brand} href={href(NAV[0].to)} aria-label="Scepter">
          <Logo size={26} />
          <span>Scepter</span>
        </a>
        <Nav className={css.nav} current={route.page} />
        <Rates />
        <ModeSwitch />
        <Status onSignOut={onSignOut} />
      </header>
      <Banner />
      <main className={css.main}>
        <PageOf route={route} />
      </main>
      <Nav className={css.tabbar} current={route.page} />
    </div>
  )
}

function PageOf({ route }: { route: Route }) {
  switch (route.page) {
    case 'groups':
      return <GroupsPage route={route} />
    case 'connections':
      return <ConnectionsPage route={route} />
    case 'rule-sets':
      return <RuleSetsPage />
    case 'logs':
      return <LogsPage />
    case 'diagnostics':
      return <DiagnosticsPage />
  }
}

function Nav({ className, current }: { className: string; current: Page }) {
  return (
    <nav className={className} aria-label="页面">
      {NAV.map(({ page, label, icon, to }) => (
        <a key={page} href={href(to)} aria-current={page === current ? 'page' : undefined}>
          <Icon name={icon} />
          {label}
        </a>
      ))}
    </nav>
  )
}

const lastDownload = (t: TrafficState | null) => t?.download.at(-1) ?? null
const lastUpload = (t: TrafficState | null) => t?.upload.at(-1) ?? null

function Rates() {
  const { traffic, link } = useSession()
  const online = useStore(link, (l) => l.state === 'online')
  const download = useStore(traffic, lastDownload)
  const upload = useStore(traffic, lastUpload)
  return (
    <a className={css.rates} href={href({ page: 'diagnostics' })} title="查看流量">
      <Rate label="下行" mark="↓" className={css.download} value={online ? download : null} />
      <Rate label="上行" mark="↑" className={css.upload} value={online ? upload : null} />
    </a>
  )
}

function Rate(props: { label: string; mark: string; className: string; value: number | null }) {
  return (
    <span className={css.rate}>
      <span className={props.className} aria-hidden="true">
        {props.mark}
      </span>
      <span className="visually-hidden">{props.label}</span>
      {rate(props.value)}
    </span>
  )
}

function ModeSwitch() {
  const session = useSession()
  const mode = useStore(session.policy, (p) => p.mode)
  const setting = useStore(session.commands.settingMode)
  const run = useRun()
  const current = setting ?? mode?.mode ?? null
  const target =
    mode?.mode === 'global' ? mode.global_target : mode?.mode === 'direct' ? mode.direct_target : null
  const change = (next: ModeName) => {
    if (run) void setMode(session, run, next)
  }
  const disabled = run === null || setting !== null || mode === null
  return (
    <div className={css.mode} title={target === null ? undefined : `新连接都走 ${target}`}>
      {target !== null && <span className={css.target}>→ {target}</span>}
      <div className={css.wide}>
        <Segmented
          label="出站模式"
          options={MODES}
          value={current}
          accent={current !== 'rule'}
          disabled={disabled}
          onChange={change}
        />
      </div>
      <div className={css.narrow}>
        <Select
          label="出站模式"
          options={MODES}
          value={(current ?? 'rule') as ModeName}
          disabled={disabled}
          onChange={change}
        />
      </div>
    </div>
  )
}

const THEMES: { value: Theme; label: string }[] = [
  { value: 'system', label: '跟随系统' },
  { value: 'light', label: '浅色' },
  { value: 'dark', label: '深色' },
]

function Status({ onSignOut }: { onSignOut: () => void }) {
  const { client, link, runtime } = useSession()
  const { state, run } = useStore(link)
  const version = useStore(runtime, (r) => r.scepter_version)
  const look = useStore(theme)
  const host = client.endpoint.replace(/^https?:\/\//, '')
  const [tone, text] =
    state === 'online'
      ? run === null
        ? [css.warn, '内核没有运行']
        : [css.good, '已连接']
      : state === 'failed'
        ? [css.bad, '连不上']
        : [css.warn, state === 'waiting' ? '等待重连' : '正在连接']
  return (
    <Popover.Root>
      <Popover.Trigger className={css.status} aria-label={`${host}，${text}`}>
        <span className={cx(css.dot, tone)} />
        <span className={css.host}>{host}</span>
        <Icon name="down" size={14} />
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner className={css.positioner} sideOffset={8} align="end" collisionPadding={12}>
          <Popover.Popup className={css.popup} aria-label="内核和面板">
            <dl className={css.facts}>
              <dt>状态</dt>
              <dd>{text}</dd>
              <dt>地址</dt>
              <dd className="mono">{host}</dd>
              <dt>内核版本</dt>
              <dd className="mono">{version || UNKNOWN}</dd>
            </dl>
            <Segmented label="外观" options={THEMES} value={look} onChange={setTheme} />
            <Button onClick={onSignOut}>退出，连接别的内核</Button>
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  )
}

function Banner() {
  const session = useSession()
  const link = useStore(session.link)
  const route = useRoute()
  if (link.state === 'online') {
    if (link.run !== null) return null
    return (
      <Notice tone="info" title="内核没有运行">
        启动后会自动恢复。
        {route.page !== 'logs' && <a href={href({ page: 'logs' })}>查看日志</a>}
      </Notice>
    )
  }
  if (link.state === 'failed') {
    return (
      <Notice tone="bad" title="内核拒绝了事件流的请求">
        内核和面板的版本可能对不上。
        <Button look="text" onClick={() => session.retry()}>
          再试一次
        </Button>
      </Notice>
    )
  }
  // 刚打开、切回来时一下就连上了，不闪一条横幅
  if (link.error === null) return null
  return (
    <Notice tone="warn" title={link.error === 'busy' ? '打开的面板太多了' : '和内核断开了，正在重连'}>
      {link.error === 'busy'
        ? '一个内核最多同时开 16 个面板，关掉几个再试。'
        : link.updatedAt !== null && `下面是 ${clock(link.updatedAt)} 的数据。`}
      <Button look="text" onClick={() => session.retry()}>
        马上重试
      </Button>
    </Notice>
  )
}

function Notice(props: { tone: 'info' | 'warn' | 'bad'; title: string; children: ReactNode }) {
  return (
    <div className={cx(css.notice, css[props.tone])} role="status">
      <Icon name={props.tone === 'info' ? 'info' : 'alert'} />
      <strong>{props.title}</strong>
      <span className={css.detail}>{props.children}</span>
    </div>
  )
}
