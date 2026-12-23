import { Toast } from '@base-ui/react/toast'
import { cx } from '../lib/cx'
import { Icon, type IconName } from './Icon'
import { manager, type Tone } from './toast'
import css from './Toaster.module.css'

const ICONS: Record<Tone, IconName> = { good: 'check', warn: 'alert', bad: 'alert' }

/** 轻提示显示的地方，整个应用放一个。 */
export function Toaster() {
  return (
    <Toast.Provider toastManager={manager} limit={3}>
      <Toast.Portal>
        <Toast.Viewport className={css.viewport}>
          <List />
        </Toast.Viewport>
      </Toast.Portal>
    </Toast.Provider>
  )
}

function List() {
  const { toasts } = Toast.useToastManager()
  return toasts.map((item) => {
    const tone = (item.type ?? 'good') as Tone
    return (
      <Toast.Root key={item.id} toast={item} className={css.toast} swipeDirection={['down', 'right']}>
        <Toast.Content className={css.content}>
          <span className={cx(css.icon, css[tone])}>
            <Icon name={ICONS[tone]} />
          </span>
          <Toast.Title className={css.title} />
          <Toast.Action className={css.action} />
          <Toast.Close className={css.close} aria-label="关闭提示">
            <Icon name="x" size={14} />
          </Toast.Close>
        </Toast.Content>
      </Toast.Root>
    )
  })
}
