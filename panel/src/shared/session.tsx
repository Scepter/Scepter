import { createContext, use } from 'react'
import type { Session } from '../session/session'
import { useStore } from '../session/store'

export const SessionContext = createContext<Session | null>(null)

export function useSession(): Session {
  const session = use(SessionContext)
  if (!session) throw new Error('不在 SessionContext 里')
  return session
}

/** 现在能对哪一次运行下命令。没连着、没有运行中的内核是 null。 */
export function useRun(): string | null {
  return useStore(useSession().link, (link) => (link.state === 'online' ? (link.run ?? null) : null))
}
