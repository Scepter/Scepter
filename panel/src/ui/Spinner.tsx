import { Icon } from './Icon'
import css from './Spinner.module.css'

/** 转圈。`label`：旁边没有文字说明在做什么时，读屏念的。 */
export function Spinner({ size = 14, label }: { size?: number; label?: string }) {
  return (
    <span className={css.spin} role={label && 'img'} aria-label={label}>
      <Icon name="loader" size={size} />
    </span>
  )
}
