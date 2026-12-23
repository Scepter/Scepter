import { cx } from '../../lib/cx'
import type { Health } from '../../lib/policy'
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
