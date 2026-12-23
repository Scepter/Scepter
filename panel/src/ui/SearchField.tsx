import { Input } from '@base-ui/react/input'
import { Icon } from './Icon'
import css from './SearchField.module.css'

interface Props {
  label: string
  value: string
  onChange: (value: string) => void
}

export function SearchField({ label, value, onChange }: Props) {
  return (
    <label className={css.root}>
      <Icon name="search" size={14} />
      <Input
        type="search"
        aria-label={label}
        placeholder={label}
        value={value}
        autoComplete="off"
        spellCheck={false}
        onValueChange={onChange}
      />
    </label>
  )
}
