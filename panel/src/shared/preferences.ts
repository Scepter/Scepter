import { Store } from '../session/store'

// 存在浏览器里的东西。隐私模式、被禁用时读写会抛，当成没有。

const ENDPOINT = 'scepter.endpoint'
const TOKEN = 'scepter.token'
const THEME = 'scepter.theme'

function read(storage: () => Storage, key: string): string | null {
  try {
    return storage().getItem(key)
  } catch {
    return null
  }
}

function write(storage: () => Storage, key: string, value: string | null): void {
  try {
    if (value === null) storage().removeItem(key)
    else storage().setItem(key, value)
  } catch {
    // 存不下就只在这一次有效
  }
}

const local = () => localStorage
const session = () => sessionStorage

export interface Login {
  endpoint: string
  token: string
  /** 令牌留在这个浏览器里；不勾只留在这个标签页。 */
  remember: boolean
}

/** 上次登录的；没登录过、退出了是 null。令牌和它的地址存在一起，不会发给别的地址。 */
export function savedLogin(): Login | null {
  for (const [storage, remember] of [
    [session, false],
    [local, true],
  ] as const) {
    const text = read(storage, TOKEN)
    if (text === null) continue
    try {
      const { endpoint, token } = JSON.parse(text) as Partial<Login>
      if (typeof endpoint === 'string' && typeof token === 'string') {
        return { endpoint, token, remember }
      }
    } catch {
      // 坏了的当没有
    }
  }
  return null
}

export function saveLogin({ endpoint, token, remember }: Login): void {
  forgetToken()
  write(local, ENDPOINT, endpoint)
  write(remember ? local : session, TOKEN, JSON.stringify({ endpoint, token }))
}

function forgetToken(): void {
  write(local, TOKEN, null)
  write(session, TOKEN, null)
}

/** 忘掉这一份令牌。别的标签页可能刚存了新的，那份留着。 */
export function forget({ endpoint, token }: Login): void {
  const text = JSON.stringify({ endpoint, token })
  for (const storage of [local, session]) {
    if (read(storage, TOKEN) === text) write(storage, TOKEN, null)
  }
}

export function lastEndpoint(): string | null {
  return read(local, ENDPOINT)
}

export type Theme = 'system' | 'light' | 'dark'

function savedTheme(): Theme {
  const value = read(local, THEME)
  return value === 'light' || value === 'dark' ? value : 'system'
}

export const theme = new Store<Theme>(savedTheme())

export function setTheme(value: Theme): void {
  write(local, THEME, value === 'system' ? null : value)
  theme.set(value)
}

/** 把外观写到 `<html data-theme>` 上，跟着系统的变化走。 */
export function watchTheme(): void {
  const dark = matchMedia('(prefers-color-scheme: dark)')
  const apply = () => {
    const isDark = theme.value === 'dark' || (theme.value === 'system' && dark.matches)
    document.documentElement.dataset.theme = isDark ? 'dark' : 'light'
  }
  theme.subscribe(apply)
  dark.addEventListener('change', apply)
  apply()
}

export type MemberOrder = 'config' | 'delay'

const ORDER = 'scepter.member-order'

/** 分组的成员按什么排。 */
export const memberOrder = new Store<MemberOrder>(read(local, ORDER) === 'delay' ? 'delay' : 'config')

export function setMemberOrder(value: MemberOrder): void {
  write(local, ORDER, value === 'config' ? null : value)
  memberOrder.set(value)
}
