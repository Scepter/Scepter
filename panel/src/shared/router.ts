import { useSyncExternalStore } from 'react'

// 路由在 `#` 后面：不要求服务器把所有地址改写到 index.html。
// 搜索的内容不进地址：里面可能有域名、IP，会留在浏览器的历史里。

export type Route =
  | { page: 'groups'; group: string | null }
  | {
      page: 'connections'
      tab: 'active' | 'closed'
      /** 打开详情的那一条。 */
      connection: string | null
      /** 只看经过这个分组或节点的。 */
      via: string | null
    }
  | { page: 'rule-sets' }
  | { page: 'logs' }
  | { page: 'diagnostics' }

export type Page = Route['page']

export function parseRoute(hash: string): Route {
  const [path, search = ''] = hash.replace(/^#\/?/, '').split('?', 2)
  const [page, ...rest] = path.split('/')
  const id = decode(rest.join('/'))
  switch (page) {
    case 'connections': {
      const params = new URLSearchParams(search)
      return {
        page,
        tab: params.get('tab') === 'closed' ? 'closed' : 'active',
        connection: id,
        via: params.get('via') || null,
      }
    }
    case 'rule-sets':
    case 'logs':
    case 'diagnostics':
      return { page }
    default:
      return { page: 'groups', group: page === 'groups' ? id : null }
  }
}

function decode(text: string): string | null {
  if (!text) return null
  try {
    return decodeURIComponent(text)
  } catch {
    // 手改坏了的地址
    return null
  }
}

export function href(route: Route): string {
  switch (route.page) {
    case 'groups':
      return route.group === null ? '#/groups' : `#/groups/${encodeURIComponent(route.group)}`
    case 'connections': {
      const params = new URLSearchParams()
      if (route.tab === 'closed') params.set('tab', 'closed')
      if (route.via) params.set('via', route.via)
      const id = route.connection === null ? '' : `/${encodeURIComponent(route.connection)}`
      const search = params.size > 0 ? `?${params}` : ''
      return `#/connections${id}${search}`
    }
    default:
      return `#/${route.page}`
  }
}

/** `replace`：不在历史里留一步（换一条详情）。 */
export function navigate(route: Route, { replace = false } = {}): void {
  const next = href(route)
  if (next === location.hash) return
  if (replace) {
    history.replaceState(null, '', next)
    // replaceState 自己不发事件
    dispatchEvent(new HashChangeEvent('hashchange'))
  } else {
    location.hash = next
  }
}

let cache: { hash: string; route: Route } | null = null

export function currentRoute(): Route {
  if (cache?.hash !== location.hash) cache = { hash: location.hash, route: parseRoute(location.hash) }
  return cache.route
}

function subscribe(listener: () => void): () => void {
  addEventListener('hashchange', listener)
  return () => removeEventListener('hashchange', listener)
}

export function useRoute(): Route {
  return useSyncExternalStore(subscribe, currentRoute)
}
