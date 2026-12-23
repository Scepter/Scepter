import { Radio } from '@base-ui/react/radio'
import { RadioGroup } from '@base-ui/react/radio-group'
import { cx } from '../lib/cx'
import css from './Segmented.module.css'

interface Props<T extends string> {
  label: string
  options: { value: T; label: string }[]
  /** 不在 `options` 里（没读到、不认识）就一个都不选中。 */
  value: string | null
  /** 选中时用强调色：提醒现在不是平常的状态。 */
  accent?: boolean
  disabled?: boolean
  onChange: (value: T) => void
}

/** 几选一。 */
export function Segmented<T extends string>({
  label,
  options,
  value,
  accent = false,
  disabled = false,
  onChange,
}: Props<T>) {
  return (
    <RadioGroup
      className={cx(css.root, accent && css.accent)}
      aria-label={label}
      value={value}
      disabled={disabled}
      onValueChange={(next) => onChange(next as T)}
    >
      {options.map((option) => (
        <Radio.Root key={option.value} value={option.value} className={css.option}>
          {option.label}
        </Radio.Root>
      ))}
    </RadioGroup>
  )
}
