import { ApiError, NetworkError, type Client } from '../api/client'
import { readFrames, StreamBroken, type Frame } from '../api/sse'
import type {
  ConnectionPage,
  Group,
  Hello,
  LogLevel,
  LogPage,
  Mode,
  RuleSet,
  Runtime,
  Topic,
  Traffic,
} from '../api/types'
import { Commands } from './commands'
import { ConnectionsStore } from './connections'
import { LogsStore } from './logs'
import { PolicyStore } from './policy'
import { RuleSetsStore } from './rule-sets'
import { Store } from './store'
import { TrafficStore } from './traffic'

export interface Link {
  state:
    | 'connecting'
    | 'online'
    /** 断了，等着重连。手上的数据是断开时的。 */
    | 'waiting'
    /** 页面在后台，主动断开的。 */
    | 'paused'
    /** 重试也没用，不再重试。 */
    | 'failed'
  error: 'offline' | 'busy' | 'incompatible' | null
  /** 最后一次收到事件的墙钟。 */
  updatedAt: number | null
  /** 现在的运行。`undefined` 是还没收到过 hello，null 是没有运行中的内核。 */
  run: string | null | undefined
}

const TOPICS: Topic[] = ['mode', 'groups', 'traffic', 'connections']

/** 服务端 15 秒至少有一行保活。 */
const IDLE = 35_000
const CONNECT_TIMEOUT = 10_000
const BACKOFF = [1000, 2000, 4000, 8000, 15_000]
const BUSY_RETRY = 30_000
/** 连上这么久才算站稳，下次断开从头退避。 */
const STEADY = 10_000
/** 在后台多久就断开，不占服务端的名额。 */
const HIDDEN_GRACE = 60_000

/**
 * 一次登录：一个地址、一个令牌、一条事件流，和从它攒出来的状态。
 *
 * 换地址、退出时整个丢掉。事件流是状态的唯一来源；写请求的结果见 `PolicyStore`。
 */
export class Session {
  readonly client: Client
  readonly policy = new PolicyStore()
  readonly ruleSets = new RuleSetsStore()
  readonly traffic = new TrafficStore()
  readonly connections = new ConnectionsStore()
  readonly logs = new LogsStore()
  readonly runtime: Store<Runtime>
  readonly link = new Store<Link>({
    state: 'connecting',
    error: null,
    updatedAt: null,
    run: undefined,
  })
  readonly logLevel = new Store<LogLevel>('info')

  readonly commands: Commands

  private readonly onUnauthorized: () => void
  private started = false
  private closed = new AbortController()
  /** 现在这条流。换了以后，旧的就算还有回调排着队也不再起作用。 */
  private stream: AbortController | null = null
  private streamTopics: Topic[] = []
  /** 正在做的后台读，每样一个。`target` 是为哪个进程、哪次运行读的。 */
  private readonly loading = new Map<string, { target: string; stop: AbortController }>()
  private resume: string | null = null
  private failures = 0
  /** 这条流收到第一个 hello 的时刻。 */
  private onlineSince: number | null = null
  private processId: string
  private wantsLogs = false
  private wake: (() => void) | null = null
  private hiddenTimer: ReturnType<typeof setTimeout> | undefined

  constructor(client: Client, runtime: Runtime, onUnauthorized: () => void) {
    this.client = client
    this.runtime = new Store(runtime)
    this.processId = runtime.process_id
    this.onUnauthorized = onUnauthorized
    this.commands = new Commands(this)
    client.onUnauthorized = () => this.unauthorized()
  }

  /** 会话关了时中止。 */
  get signal(): AbortSignal {
    return this.closed.signal
  }

  /** 关了以后还能再开（开发时 React 会把 effect 多跑一遍）。 */
  start(): void {
    this.close()
    this.closed = new AbortController()
    this.started = true
    const { signal } = this.closed
    document.addEventListener('visibilitychange', this.onVisibility, { signal })
    addEventListener('pagehide', this.pause, { signal })
    addEventListener('pageshow', this.unpause, { signal })
    addEventListener('online', () => this.wake?.(), { signal })
    this.open()
    // 可能一开始就在后台（在新标签页里打开）
    if (document.hidden) this.onVisibility()
  }

  close(): void {
    this.started = false
    this.closed.abort()
    this.stream?.abort()
    clearTimeout(this.hiddenTimer)
  }

  /** 日志只在看的时候订阅。换主题是带着续传标记重开，别的主题从原位接着。 */
  watchLogs(on: boolean): void {
    if (this.wantsLogs === on) return
    this.wantsLogs = on
    this.reopen()
  }

  setLogLevel(level: LogLevel): void {
    if (level === this.logLevel.value) return
    this.logLevel.set(level)
    // 旧级别的先留着（界面不显示）：续传标记还是按它记的，马上切回来时服务端只给后面的
    this.reopen()
  }

  /** 不等了，马上重连。 */
  retry(): void {
    if (this.link.value.state === 'failed') this.reopen()
    else this.wake?.()
  }

  /** 任何请求回了 401：这次登录作废。 */
  unauthorized(): void {
    if (!this.started) return
    this.close()
    this.onUnauthorized()
  }

  private patch(change: Partial<Link>): void {
    this.link.set({ ...this.link.value, ...change })
  }

  private readonly onVisibility = () => {
    clearTimeout(this.hiddenTimer)
    if (document.hidden) this.hiddenTimer = setTimeout(this.pause, HIDDEN_GRACE)
    else this.unpause()
  }

  private readonly pause = () => {
    this.stream?.abort()
    this.stream = null
    if (this.link.value.state !== 'failed') this.patch({ state: 'paused', error: null })
  }

  private readonly unpause = () => {
    if (this.link.value.state === 'paused') this.reopen()
    else this.wake?.()
  }

  private reopen(): void {
    // React 先跑子组件的 effect：页面可能在 `start` 之前就说要日志。那时先记着，不能多开一条流
    if (!this.started) return
    // 在后台暂停着：回来时按新的主题开
    if (document.hidden && this.link.value.state === 'paused') return
    this.stream?.abort()
    this.open()
  }

  private open(): void {
    const stream = new AbortController()
    this.stream = stream
    void this.run(stream.signal)
  }

  private async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      if (this.link.value.state !== 'online') this.patch({ state: 'connecting' })
      this.onlineSince = null
      let error: unknown = null
      try {
        await this.read(signal)
      } catch (caught) {
        error = caught
      }
      if (signal.aborted) return
      if (this.onlineSince !== null && performance.now() - this.onlineSince > STEADY) this.failures = 0

      let delay = BACKOFF[Math.min(this.failures, BACKOFF.length - 1)] * (0.8 + Math.random() * 0.4)
      this.failures += 1
      if (error instanceof ApiError) {
        // 已经在 `unauthorized` 里收拾了
        if (error.status === 401) return
        if (error.code === 'too_many_streams') {
          delay = BUSY_RETRY
          this.patch({ state: 'waiting', error: 'busy' })
        } else if (error.status >= 500) {
          this.patch({ state: 'waiting', error: 'offline' })
        } else {
          const changed = await this.topicsChanged(signal)
          if (signal.aborted) return
          if (changed === true) continue
          if (changed === false) {
            this.patch({ state: 'failed', error: 'incompatible' })
            return
          }
          this.patch({ state: 'waiting', error: 'offline' })
        }
      } else {
        // 读到一半解析出错：手上的状态不可信，从头来
        if (error && !(error instanceof NetworkError) && !(error instanceof StreamBroken) && !isAbort(error)) {
          console.error('处理事件流出错', error)
          this.resume = null
        }
        this.patch({ state: 'waiting', error: 'offline' })
      }
      if (document.hidden) return this.pause()
      await this.sleep(delay, signal)
    }
  }

  /**
   * 换了一个没有日志缓冲、不能管理规则集的进程：带着它不认识的主题订阅，整条流都会被 400 拒绝。
   * 重读一次能力，确实变了就再试。null 是没读到，还不知道。
   */
  private async topicsChanged(signal: AbortSignal): Promise<boolean | null> {
    const before = this.topics().join()
    if (before === TOPICS.join()) return false
    try {
      this.runtime.set(await this.client.runtime(signal))
    } catch {
      return null
    }
    return this.topics().join() !== before
  }

  private topics(): Topic[] {
    const { features } = this.runtime.value
    const topics = [...TOPICS]
    if (features.includes('rule-sets')) topics.push('rule-sets')
    if (this.wantsLogs && features.includes('logs')) topics.push('logs')
    return topics
  }

  private async read(signal: AbortSignal): Promise<void> {
    const attempt = new AbortController()
    const abort = () => attempt.abort()
    signal.addEventListener('abort', abort)
    const timer = setTimeout(abort, CONNECT_TIMEOUT)
    try {
      // 不看日志时也带着级别：服务端按它决定续传标记里的日志位置还算不算数
      this.streamTopics = this.topics()
      const body = await this.client.events(
        this.streamTopics,
        this.logLevel.value,
        this.resume,
        attempt.signal,
      )
      await readFrames(body, IDLE, (frame) => {
        if (signal.aborted) return
        // 收到第一帧（hello）才算连上：前面的代理可能先回了头，后面没人
        clearTimeout(timer)
        this.apply(frame)
        // 用上了才记。标记只对手上的这份状态有意义，所以也不存到浏览器里
        if (frame.id !== null) this.resume = frame.id
      })
    } finally {
      clearTimeout(timer)
      signal.removeEventListener('abort', abort)
      attempt.abort()
    }
  }

  private apply(frame: Frame): void {
    const data: unknown = JSON.parse(frame.data)
    switch (frame.event) {
      case 'hello':
        this.hello(data as Hello)
        break
      case 'mode':
        this.policy.applyMode(data as Mode)
        break
      case 'group':
        this.policy.applyGroup((data as { group: Group }).group)
        break
      case 'rule-sets':
        this.ruleSets.apply(data as { rule_sets: RuleSet[] })
        break
      case 'traffic':
        this.traffic.apply(data as Traffic)
        break
      case 'connections':
        this.connections.apply(data as ConnectionPage)
        break
      case 'logs':
        this.logs.apply(data as LogPage, this.logLevel.value)
        break
      case 'stopped':
        this.changeRun(null)
        break
      // 不认识的是以后加的
    }
    this.patch({ updatedAt: Date.now() })
  }

  private hello(hello: Hello): void {
    if (hello.process_id !== this.processId) {
      this.processId = hello.process_id
      this.logs.clear()
    }
    this.onlineSince ??= performance.now()
    this.changeRun(hello.run_id)
    this.patch({ state: 'online', error: null })
    const { process_id: process, run_id: run } = hello
    const target = `${process}/${run}`
    const current = (r: Runtime) => r.process_id === process && r.run_id === run
    // hello 里没有版本、能力、启动时间
    void this.load('runtime', target, () => !current(this.runtime.value), async (signal) => {
      const runtime = await this.client.runtime(signal)
      if (signal.aborted || !current(runtime)) return
      this.runtime.set(runtime)
      // 能力变了：现在这条流订的主题不对
      if (this.streamTopics.join() !== this.topics().join()) this.reopen()
    })
    if (run === null) return
    void this.load('groups', target, () => !this.policy.value.loaded, async (signal) => {
      const { groups } = await this.client.groups(run, signal)
      if (!signal.aborted && this.link.value.run === run) this.policy.applyCatalog(groups)
    })
  }

  private changeRun(run: string | null): void {
    if (this.link.value.run === run) return
    this.patch({ run })
    // 先作废命令：下面清状态时会叫醒还在等结果的
    this.commands.reset()
    this.policy.clear()
    this.ruleSets.clear()
    this.traffic.clear()
    this.connections.clear()
  }

  /**
   * 读到不再需要为止。换了目标，之前的取消：旧的响应不能写进来，也不用等它。
   * 断开着就不试了，重连后的 hello 会再来。
   */
  private async load(
    name: string,
    target: string,
    needed: () => boolean,
    work: (signal: AbortSignal) => Promise<void>,
  ): Promise<void> {
    const last = this.loading.get(name)
    if (last?.target === target && !last.stop.signal.aborted) return
    last?.stop.abort()
    const stop = new AbortController()
    const { signal } = stop
    const closed = this.signal
    const abort = () => stop.abort()
    closed.addEventListener('abort', abort)
    this.loading.set(name, { target, stop })
    while (!signal.aborted && this.link.value.state === 'online' && needed()) {
      try {
        await work(signal)
      } catch {
        // 下面等一会再来
      }
      if (!signal.aborted && needed()) await new Promise((resolve) => setTimeout(resolve, 2000))
    }
    closed.removeEventListener('abort', abort)
    if (this.loading.get(name)?.stop === stop) this.loading.delete(name)
  }

  private sleep(ms: number, signal: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer)
        signal.removeEventListener('abort', done)
        if (this.wake === done) this.wake = null
        resolve()
      }
      const timer = setTimeout(done, ms)
      signal.addEventListener('abort', done)
      this.wake = done
    })
  }
}

/** 连接超时是我们自己中止的（换流、暂停时中止的在前面已经返回了）。 */
function isAbort(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError'
}
