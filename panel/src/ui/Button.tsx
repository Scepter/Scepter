import { Button as Base } from '@base-ui/react/button'
import type { ComponentProps, ReactNode } from 'react'
import { cx } from '../lib/cx'
import css from './Button.module.css'
import { Icon } from './Icon'

type Look = 'primary' | 'secondary' | 'danger' | 'text'

interface Props extends Omit<ComponentProps<typeof Base>, 'className'> {
  look?: Look
  /** 正在做：转圈，不能再点，但焦点留着。 */
  busy?: boolean
  className?: string
}

export function Button({ look = 'secondary', busy = false, disabled, className, children, ...rest }: Props) {
  return (
    <Base
      {...rest}
      className={cx(css.button, css[look], className)}
      disabled={disabled || busy}
      focusableWhenDisabled={busy}
      aria-busy={busy || undefined}
    >
      {busy && (
        <span className={css.spin}>
          <Icon name="loader" size={14} />
        </span>
      )}
      {children}
    </Base>
  )
}

interface IconButtonProps extends Omit<ComponentProps<typeof Base>, 'className'> {
  label: string
  className?: string
  children: ReactNode
}

export function IconButton({ label, className, children, ...rest }: IconButtonProps) {
  return (
    <Base aria-label={label} title={label} {...rest} className={cx(css.icon, className)}>
      {children}
    </Base>
  )
}
