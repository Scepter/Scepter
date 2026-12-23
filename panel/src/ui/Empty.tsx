import type { ReactNode } from 'react'
import css from './Empty.module.css'

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className={css.root}>
      <p className={css.title}>{title}</p>
      {children && <p>{children}</p>}
    </div>
  )
}
