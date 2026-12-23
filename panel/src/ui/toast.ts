import { Toast } from '@base-ui/react/toast'

export type Tone = 'good' | 'warn' | 'bad'

/** 给 `Toaster` 用。 */
export const manager = Toast.createToastManager()

interface Options {
  tone?: Tone
  action?: { label: string; run: () => void }
}

/** 全收起来：它们的操作属于已经结束的会话。 */
export function clearToasts(): void {
  manager.close()
}

/** 轻提示。哪里都能调，不用在组件里。 */
export function toast(text: string, { tone = 'good', action }: Options = {}): void {
  const id = manager.add({
    title: text,
    type: tone,
    // 要读原因、要考虑点不点的多留一会
    timeout: tone === 'good' && !action ? 4000 : 9000,
    priority: tone === 'bad' ? 'high' : 'low',
    actionProps: action && {
      children: action.label,
      onClick: () => {
        manager.close(id)
        action.run()
      },
    },
  })
}

