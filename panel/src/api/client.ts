import type {
  Counters,
  Group,
  GroupChanged,
  GroupReply,
  LogLevel,
  ModeChanged,
  ModeName,
  Problem,
  RuleSet,
  Runtime,
  Stats,
  Topic,
} from './types'

/** 服务端回了错误。按 `code` 分支，不解析 `detail`。 */
export class ApiError extends Error {
  readonly status: number
  readonly code: string

  constructor(problem: Problem) {
    super(problem.detail || problem.title)
    this.name = 'ApiError'
    this.status = problem.status
    this.code = problem.code
  }
}

/** 没有拿到响应：连不上、被 CORS 拦下、超时。浏览器不告诉网页是哪一种。 */
export class NetworkError extends Error {
  override name = 'NetworkError'
}

// 切换要等保存完才回复，锁被占着时最多 2 秒，几次切换还要排队
const REQUEST_TIMEOUT = 15_000

export class Client {
  readonly endpoint: string
  private readonly token: string
  /** 令牌不再有效。哪个请求先发现都一样。 */
  onUnauthorized: (() => void) | null = null

  constructor(endpoint: string, token: string) {
    this.endpoint = endpoint
    this.token = token
  }

  runtime(signal?: AbortSignal): Promise<Runtime> {
    return this.json('GET', '/v1/runtime', { signal })
  }

  groups(run: string, signal?: AbortSignal): Promise<{ groups: Group[] }> {
    return this.json('GET', '/v1/groups', { run, signal })
  }

  stats(run: string, signal?: AbortSignal): Promise<Stats> {
    return this.json('GET', '/v1/stats', { run, signal })
  }

  counters(run: string, ids: string[], signal?: AbortSignal): Promise<Counters> {
    const query = ids.map(encodeURIComponent).join(',')
    return this.json('GET', `/v1/connections/counters?ids=${query}`, { run, signal })
  }

  setMode(run: string, mode: ModeName, signal?: AbortSignal): Promise<ModeChanged> {
    return this.json('PUT', '/v1/mode', { run, body: { mode }, signal })
  }

  select(run: string, group: string, member: string, signal?: AbortSignal): Promise<GroupChanged> {
    return this.json('PUT', `/v1/groups/${encodeURIComponent(group)}/selection`, {
      run,
      body: { member },
      signal,
    })
  }

  /** `member` 是 `null` 时测整个分组。 */
  probe(run: string, group: string, member: string | null, signal?: AbortSignal): Promise<GroupReply> {
    const path = member === null ? '' : `/members/${encodeURIComponent(member)}`
    return this.json('POST', `/v1/groups/${encodeURIComponent(group)}${path}/probe`, { run, signal })
  }

  /** `id` 是 `null` 时更新全部。受理就返回。 */
  updateRuleSets(run: string, id: string | null, signal?: AbortSignal): Promise<{ rule_sets: RuleSet[] }> {
    const body = id === null ? undefined : { id }
    return this.json('POST', '/v1/rule-sets/update', { run, body, signal })
  }

  closeConnection(run: string, id: string, signal?: AbortSignal): Promise<{ accepted: boolean }> {
    return this.json('DELETE', `/v1/connections/${encodeURIComponent(id)}`, { run, signal })
  }

  closeAll(run: string, signal?: AbortSignal): Promise<{ accepted_count: number }> {
    return this.json('POST', '/v1/connections/close-all', { run, signal })
  }

  /** 打开事件流，返回响应体。 */
  async events(
    topics: Topic[],
    level: LogLevel,
    resume: string | null,
    signal: AbortSignal,
  ): Promise<ReadableStream<Uint8Array>> {
    const query = new URLSearchParams({ topics: topics.join(','), log_level: level })
    const headers: Record<string, string> = { Accept: 'text/event-stream' }
    if (resume) headers['Last-Event-ID'] = resume
    const response = await this.send('GET', `/v1/events?${query}`, headers, undefined, signal)
    if (!response.body) throw new NetworkError('响应没有内容')
    return response.body
  }

  private async json<T>(
    method: string,
    path: string,
    options: { run?: string; body?: unknown; signal?: AbortSignal },
  ): Promise<T> {
    const headers: Record<string, string> = {}
    if (options.run !== undefined) headers['Scepter-Run'] = options.run
    let body: string | undefined
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json'
      body = JSON.stringify(options.body)
    }
    const timeout = AbortSignal.timeout(REQUEST_TIMEOUT)
    const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
    const response = await this.send(method, path, headers, body, signal)
    try {
      return (await response.json()) as T
    } catch (error) {
      if (options.signal?.aborted) throw error
      throw new NetworkError('响应不是 Control API 的 JSON')
    }
  }

  private async send(
    method: string,
    path: string,
    headers: Record<string, string>,
    body: string | undefined,
    signal: AbortSignal,
  ): Promise<Response> {
    // Unix socket 前面接了代理、又没配 secret 时可以不填令牌
    if (this.token) headers.Authorization = `Bearer ${this.token}`
    let response: Response
    try {
      response = await fetch(this.endpoint + path, {
        method,
        headers,
        body,
        signal,
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        // 令牌只给填的那个地址，不跟着跳到别处
        redirect: 'error',
      })
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') throw error
      throw new NetworkError('连不上内核')
    }
    if (response.ok) return response
    const error = await problem(response)
    if (error.status === 401) this.onUnauthorized?.()
    throw error
  }
}

async function problem(response: Response): Promise<ApiError> {
  const fallback: Problem = {
    status: response.status,
    code: 'unknown',
    title: response.statusText || `HTTP ${response.status}`,
    detail: '',
  }
  try {
    const body = (await response.json()) as Partial<Problem>
    return new ApiError({ ...fallback, ...body, status: response.status })
  } catch {
    return new ApiError(fallback)
  }
}

/**
 * 用户填的地址变成 `http://host:port`，不合法是 null。没写协议的当成 http（接口没有 TLS）。
 * 保留路径：前面可能有反向代理。
 */
export function parseEndpoint(text: string): string | null {
  const trimmed = text.trim()
  if (!trimmed) return null
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
    // 地址里的账号密码会跟着地址存下来，也不是这个接口的登录方式
    if (url.username || url.password || url.search || url.hash) return null
    return url.origin + url.pathname.replace(/\/+$/, '')
  } catch {
    return null
  }
}
