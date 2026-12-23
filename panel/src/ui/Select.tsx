import { Select as Base } from '@base-ui/react/select'
import { Icon } from './Icon'
import css from './Select.module.css'

interface Props<T extends string> {
  label: string
  options: { value: T; label: string }[]
  value: T
  disabled?: boolean
  onChange: (value: T) => void
}

export function Select<T extends string>({ label, options, value, disabled, onChange }: Props<T>) {
  return (
    <Base.Root
      items={options}
      value={value}
      disabled={disabled}
      onValueChange={(next) => {
        if (next !== null) onChange(next as T)
      }}
    >
      <Base.Trigger className={css.trigger} aria-label={label}>
        <Base.Value />
        <Base.Icon className={css.icon}>
          <Icon name="down" size={14} />
        </Base.Icon>
      </Base.Trigger>
      <Base.Portal>
        <Base.Positioner className={css.positioner} sideOffset={6} alignItemWithTrigger={false}>
          <Base.Popup className={css.popup}>
            <Base.List className={css.list} aria-label={label}>
              {options.map((option) => (
                <Base.Item key={option.value} value={option.value} className={css.item}>
                  <Base.ItemText>{option.label}</Base.ItemText>
                  <Base.ItemIndicator className={css.check}>
                    <Icon name="check" size={14} />
                  </Base.ItemIndicator>
                </Base.Item>
              ))}
            </Base.List>
          </Base.Popup>
        </Base.Positioner>
      </Base.Portal>
    </Base.Root>
  )
}
