import { useCallback, useEffect, useState } from 'react'
import { ApiError, Client } from '../api/client'
import { ConnectPage } from '../pages/connect/ConnectPage'
import { Session } from '../session/session'
import { forget, savedLogin, saveLogin, type Login } from '../shared/preferences'
import { SessionContext } from '../shared/session'
import { clearToasts } from '../ui/toast'
import { Toaster } from '../ui/Toaster'
import { Shell } from './Shell'

type State =
  /** 用上次的登录试着连。 */
  | { at: 'restoring'; login: Login }
  | { at: 'connect'; error: string | null; login: Login | null }
  | { at: 'session'; session: Session; login: Login }

function initial(): State {
  const login = savedLogin()
  return login ? { at: 'restoring', login } : { at: 'connect', error: null, login: null }
}

export function App() {
  const [state, setState] = useState(initial)

  /** 验证地址和令牌。没成就抛出。 */
  const open = useCallback(async (login: Login): Promise<Session> => {
    const client = new Client(login.endpoint, login.token)
    const runtime = await client.runtime()
    if (typeof runtime.api_version !== 'string' || !Array.isArray(runtime.features)) {
      throw new Error('这个地址上的不是 Scepter Control API')
    }
    if (!runtime.api_version.startsWith('1.')) {
      throw new Error(`面板只支持 Control API v1，内核是 ${runtime.api_version}`)
    }
    return new Session(client, runtime, () => {
      forget(login)
      setState({ at: 'connect', error: '令牌不对，或者已经换了', login: { ...login, token: '' } })
    })
  }, [])

  function signOut() {
    if (state.at === 'session') forget(state.login)
    setState({ at: 'connect', error: null, login: null })
  }

  const restoring = state.at === 'restoring' ? state.login : null
  useEffect(() => {
    if (!restoring) return
    let stale = false
    open(restoring).then(
      (session) => {
        if (!stale) setState({ at: 'session', session, login: restoring })
      },
      (error) => {
        if (stale) return
        const invalid = error instanceof ApiError && error.status === 401
        if (invalid) forget(restoring)
        const login = invalid ? { ...restoring, token: '' } : restoring
        setState({ at: 'connect', error: explain(error, restoring.endpoint), login })
      },
    )
    return () => {
      stale = true
    }
  }, [restoring, open])

  const session = state.at === 'session' ? state.session : null
  useEffect(() => {
    session?.start()
    return () => {
      session?.close()
      clearToasts()
    }
  }, [session])

  return (
    <>
      {state.at === 'connect' && (
        <ConnectPage
          login={state.login}
          error={state.error}
          onSubmit={async (login) => {
            try {
              const session = await open(login)
              saveLogin(login)
              setState({ at: 'session', session, login })
            } catch (error) {
              setState({ at: 'connect', error: explain(error, login.endpoint), login })
            }
          }}
        />
      )}
      {session && (
        <SessionContext value={session}>
          <Shell onSignOut={signOut} />
        </SessionContext>
      )}
      <Toaster />
    </>
  )
}

function explain(error: unknown, endpoint: string): string {
  if (error instanceof ApiError) {
    return error.status === 401 ? '令牌不对' : `内核回了错误：${error.message}`
  }
  if (error instanceof Error && error.name !== 'NetworkError') return error.message
  if (location.protocol === 'https:' && endpoint.startsWith('http:')) {
    return `连不上 ${endpoint}。面板是 HTTPS 的，浏览器一般不让它连 HTTP 的地址`
  }
  // 浏览器不说是连不上还是被 CORS 拦了
  return `连不上 ${endpoint}。看看内核在不在运行，allowed-origins 里有没有 ${location.origin}`
}
