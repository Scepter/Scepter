import { Tabs as Base } from '@base-ui/react/tabs'
import type { ReactNode } from 'react'
import css from './Tabs.module.css'

interface Props<T extends string> {
  label: string
  value: T
  tabs: { value: T; label: string; count?: number }[]
  onChange: (value: T) => void
  /** 标签右边的工具。 */
  tools?: ReactNode
  /** 选中的那一页的内容。 */
  children: ReactNode
}

export function Tabs<T extends string>({ label, value, tabs, onChange, tools, children }: Props<T>) {
  return (
    <Base.Root className={css.root} value={value} onValueChange={(next) => onChange(next as T)}>
      <div className={css.bar}>
        <Base.List className={css.list} aria-label={label}>
          {tabs.map((tab) => (
            <Base.Tab key={tab.value} value={tab.value} className={css.tab}>
              {tab.label}
              {tab.count !== undefined && <span className={css.count}>{tab.count}</span>}
            </Base.Tab>
          ))}
        </Base.List>
        {tools}
      </div>
      <Base.Panel value={value} className={css.panel} tabIndex={-1}>
        {children}
      </Base.Panel>
    </Base.Root>
  )
}
