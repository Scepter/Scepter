import { AlertDialog } from '@base-ui/react/alert-dialog'
import type { ReactElement, ReactNode } from 'react'
import { Button } from './Button'
import css from './Confirm.module.css'

interface Props {
  /** 点它打开对话框。 */
  trigger: ReactElement
  title: string
  children: ReactNode
  action: string
  onConfirm: () => void
}

/** 不能撤回的操作先问一句。 */
export function Confirm({ trigger, title, children, action, onConfirm }: Props) {
  return (
    <AlertDialog.Root>
      <AlertDialog.Trigger render={trigger} />
      <AlertDialog.Portal>
        <AlertDialog.Backdrop className={css.backdrop} />
        <AlertDialog.Popup className={css.popup}>
          <AlertDialog.Title className={css.title}>{title}</AlertDialog.Title>
          <AlertDialog.Description className={css.text}>{children}</AlertDialog.Description>
          <div className={css.actions}>
            <AlertDialog.Close render={<Button>取消</Button>} />
            <AlertDialog.Close
              render={
                <Button look="danger" onClick={onConfirm}>
                  {action}
                </Button>
              }
            />
          </div>
        </AlertDialog.Popup>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  )
}
