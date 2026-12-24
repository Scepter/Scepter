import { Button } from '@base-ui/react/button'
import { cx } from '../../lib/cx'
import type { Health } from '../../lib/policy'
import { Spinner } from '../../ui/Spinner'
import css from './HealthMark.module.css'

/** `plain`：分组列表里用的，没有前面的点，没测过就什么都不写。 */
export function HealthMark({ health, plain = false }: { health: Health; plain?: boolean }) {
  if (plain && health.kind === 'unknown') return null
  const [tone, text] = describe(health)
  return (
    <span
      className={cx(css.mark, css[tone], plain && css.plain)}
      title={health.kind === 'down' ? (health.error ?? undefined) : undefined}
    >
      {text}
    </span>
  )
}

interface ButtonProps {
  health: Health
  /** 点了做什么：测谁。 */
  label: string
  /** 正在测：点换成转圈，结果还是上一次的。 */
  busy: boolean
  disabled: boolean
  onClick: () => void
}

/** 成员卡片上的延迟，点一下重新测。 */
export function HealthButton({ health, label, busy, disabled, onClick }: ButtonProps) {
  return (
    <Button
      className={css.button}
      title={label}
      aria-label={`${label}（${describe(health)[1]}）`}
      disabled={disabled || busy}
      focusableWhenDisabled={busy}
      aria-busy={busy || undefined}
      onClick={onClick}
    >
      {busy && <Spinner size={12} />}
      <HealthMark health={health} />
    </Button>
  )
}

function describe(health: Health): ['good' | 'slow' | 'bad' | 'none', string] {
  switch (health.kind) {
    case 'delay':
      return [health.slow ? 'slow' : 'good', `${health.ms} ms`]
    case 'down':
      return ['bad', health.text]
    case 'available':
      return [health.up === 0 ? 'bad' : 'none', `${health.up}/${health.total} 可用`]
    case 'unknown':
      return ['none', '未测试']
    case 'other':
      return ['none', health.text]
  }
}
