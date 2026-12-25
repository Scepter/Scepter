import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, NetworkError, type Client } from '../api/client'
import type { LogLevel, RuleSet, Runtime, Topic } from '../api/types'
import { probeKey } from './commands'
import { isProbing } from './policy'
import { Session } from './session'

const RUNTIME: Runtime = {
  api_version: '1.0',
  scepter_version: '0',
  process_id: 'p',
  run_id: 'r',
  started_at: 0,
  uptime_ms: 0,
  features: ['logs'],
}

/** 一条假的流：测试往里塞帧，看它被取消了没有。 */
class FakeStream {
  readonly topics: Topic[]
  readonly level: LogLevel
  readonly resume: string | null
  readonly signal: AbortSignal
  readonly body: ReadableStream<Uint8Array>
  private controller!: ReadableStreamDefaultController<Uint8Array>

  constructor(topics: Topic[], level: LogLevel, resume: string | null, signal: AbortSignal) {
    this.topics = topics
    this.level = level
    this.resume = resume
    this.signal = signal
    this.body = new ReadableStream({ start: (c) => void (this.controller = c) })
    // 和真的 fetch 一样：取消时响应体出错
    signal.addEventListener('abort', () => {
      this.controller.error(new DOMException('', 'AbortError'))
    })
  }

  async send(event: string, data: unknown, id: string) {
    const text = `event: ${event}\nid: ${id}\ndata: ${JSON.stringify(data)}\n\n`
    this.controller.enqueue(new TextEncoder().encode(text))
    await flush()
  }

  hello(run: string | null, id = 'h', process = 'p') {
    return this.send('hello', { process_id: process, run_id: run, topics: [], api_version: '1.0' }, id)
  }

  async drop() {
    this.controller.close()
    await flush()
  }
}

const flush = () => vi.advanceTimersByTimeAsync(0)

let page: EventTarget & { hidden: boolean }
let streams: FakeStream[]
/** 下一次打开流时抛这个。 */
let refuse: Error | null
let unauthorized: ReturnType<typeof vi.fn>
let client: Client

function make(): Session {
  return new Session(client, RUNTIME, unauthorized as () => void)
}

const live = () => streams.filter((s) => !s.signal.aborted)

beforeEach(() => {
  vi.useFakeTimers()
  page = Object.assign(new EventTarget(), { hidden: false })
  vi.stubGlobal('document', page)
  const window = new EventTarget()
  vi.stubGlobal('addEventListener', window.addEventListener.bind(window))
  streams = []
  refuse = null
  unauthorized = vi.fn()
  client = {
    runtime: vi.fn(async () => RUNTIME),
    groups: vi.fn(async () => ({ groups: [] })),
    events: async (topics: Topic[], level: LogLevel, resume: string | null, signal: AbortSignal) => {
      if (refuse) throw refuse
      const stream = new FakeStream(topics, level, resume, signal)
      streams.push(stream)
      return stream.body
    },
  } as unknown as Client
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('Session', () => {
  it('start 之前就要日志，也只开一条流', async () => {
    const session = make()
    session.watchLogs(true)
    session.start()
    await flush()
    expect(live()).toHaveLength(1)
    expect(live()[0].topics).toContain('logs')
  })

  it('关了再开（StrictMode）只剩一条流', async () => {
    const session = make()
    session.start()
    session.close()
    session.start()
    await flush()
    expect(live()).toHaveLength(1)
  })

  it('换主题时带着续传标记重开，旧流取消', async () => {
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r', 'mark')
    session.watchLogs(true)
    await flush()
    expect(live()).toHaveLength(1)
    expect(live()[0].resume).toBe('mark')
  })

  it('断了以后退避重连，恢复后回到在线', async () => {
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r', 'mark')
    await streams[0].drop()
    expect(session.link.value).toMatchObject({ state: 'waiting', error: 'offline' })
    await vi.advanceTimersByTimeAsync(1500)
    expect(live()).toHaveLength(1)
    expect(live()[0].resume).toBe('mark')
    await live()[0].hello('r')
    expect(session.link.value).toMatchObject({ state: 'online', error: null })
  })

  it('没有动静太久当作断了', async () => {
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r')
    await vi.advanceTimersByTimeAsync(36_000)
    expect(streams[0].signal.aborted).toBe(true)
    expect(session.link.value.state).not.toBe('online')
  })

  it('换了运行清掉这次运行的东西，同一次运行重连不清', async () => {
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r')
    await streams[0].send('mode', { run_id: 'r', mode: 'rule' }, 'a')
    await streams[0].hello('r')
    expect(session.policy.value.mode).not.toBeNull()
    await streams[0].hello('r2')
    expect(session.policy.value.mode).toBeNull()
    expect(session.link.value.run).toBe('r2')
  })

  it('401 停下来，只说一次', async () => {
    const session = make()
    refuse = new ApiError({ status: 401, code: 'unauthorized', title: '', detail: '' })
    session.start()
    await vi.advanceTimersByTimeAsync(60_000)
    session.unauthorized()
    expect(unauthorized).toHaveBeenCalledTimes(1)
  })

  it('在后台久了断开，不再重连，回来续上', async () => {
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r', 'mark')
    page.hidden = true
    page.dispatchEvent(new Event('visibilitychange'))
    await vi.advanceTimersByTimeAsync(61_000)
    expect(live()).toHaveLength(0)
    session.watchLogs(true)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(live()).toHaveLength(0)
    page.hidden = false
    page.dispatchEvent(new Event('visibilitychange'))
    await flush()
    expect(live()).toHaveLength(1)
    expect(live()[0]).toMatchObject({ resume: 'mark' })
    expect(live()[0].topics).toContain('logs')
  })

  it('在后台断线不重连，回来马上连', async () => {
    const session = make()
    session.start()
    await flush()
    page.hidden = true
    await streams[0].drop()
    await vi.advanceTimersByTimeAsync(120_000)
    expect(streams).toHaveLength(1)
    page.hidden = false
    page.dispatchEvent(new Event('visibilitychange'))
    await flush()
    expect(streams).toHaveLength(2)
  })

  it('换成没有日志的进程时去掉日志再试', async () => {
    const session = make()
    session.watchLogs(true)
    refuse = new ApiError({ status: 400, code: 'invalid_request', title: '', detail: '' })
    vi.mocked(client.runtime).mockImplementation(async () => {
      refuse = null
      return { ...RUNTIME, features: [] }
    })
    session.start()
    await flush()
    expect(live()).toHaveLength(1)
    expect(live()[0].topics).not.toContain('logs')
  })

  it('能管理规则集的内核才订阅规则集，换成不能的就去掉再试', async () => {
    const session = make()
    session.runtime.set({ ...RUNTIME, features: ['rule-sets'] })
    session.start()
    await flush()
    expect(live()[0].topics).toContain('rule-sets')
    await streams[0].drop()
    refuse = new ApiError({ status: 400, code: 'invalid_request', title: '', detail: '' })
    vi.mocked(client.runtime).mockImplementation(async () => {
      refuse = null
      return RUNTIME
    })
    await vi.advanceTimersByTimeAsync(2000)
    expect(live()).toHaveLength(1)
    expect(live()[0].topics).not.toContain('rule-sets')
  })

  it('坏帧之后从头读，不带续传标记', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r', 'mark')
    await streams[0].send('connections', null, 'bad')
    await vi.advanceTimersByTimeAsync(1500)
    expect(live()[0].resume).toBeNull()
  })

  it('网络错误一直重试', async () => {
    const session = make()
    refuse = new NetworkError('x')
    session.start()
    await vi.advanceTimersByTimeAsync(40_000)
    refuse = null
    await vi.advanceTimersByTimeAsync(20_000)
    expect(streams.length).toBeGreaterThan(0)
  })

  it('有响应头、一直没有第一帧也算没连上', async () => {
    const session = make()
    session.start()
    await flush()
    await vi.advanceTimersByTimeAsync(10_500)
    expect(streams[0].signal.aborted).toBe(true)
    expect(session.link.value.state).toBe('waiting')
  })

  it('一开始就在后台也会按时断开', async () => {
    page.hidden = true
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r')
    await vi.advanceTimersByTimeAsync(20_000)
    await streams[0].hello('r')
    await vi.advanceTimersByTimeAsync(30_000)
    await streams[0].hello('r')
    await vi.advanceTimersByTimeAsync(11_000)
    expect(live()).toHaveLength(0)
    expect(session.link.value.state).toBe('paused')
  })

  it('换级别后马上换回来，手上的还能用', async () => {
    const session = make()
    session.watchLogs(true)
    session.start()
    await flush()
    await streams[0].hello('r')
    const record = { seq: '1', time_at: 0, level: 'info', message: 'a' }
    const page = { process_id: 'p', next: '', more: false, gap: false }
    await streams[0].send('logs', { ...page, reset: true, records: [record] }, 'L1')
    session.setLogLevel('warn')
    session.setLogLevel('info')
    await flush()
    expect(live()[0]).toMatchObject({ level: 'info', resume: 'L1' })
    await live()[0].send('logs', { ...page, reset: false, records: [{ ...record, seq: '2' }] }, 'L2')
    expect(session.logs.value).toMatchObject({ level: 'info' })
    expect(session.logs.value.entries.map((e) => e.seq)).toEqual(['1', '2'])
  })

  it('进程换了，重读到有日志时补上订阅', async () => {
    client.runtime = vi.fn(async () => ({ ...RUNTIME, process_id: 'p2', run_id: 'r2' }))
    const session = new Session(client, { ...RUNTIME, features: [] }, () => {})
    session.watchLogs(true)
    session.start()
    await flush()
    expect(streams[0].topics).not.toContain('logs')
    await streams[0].hello('r2', 'h', 'p2')
    await flush()
    expect(live()).toHaveLength(1)
    expect(live()[0].topics).toContain('logs')
  })
})

describe('Commands', () => {
  async function online() {
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r')
    return session
  }

  it('对着旧运行下的命令不发出去', async () => {
    client.closeAll = vi.fn()
    const session = await online()
    await streams[0].hello('r2')
    await expect(session.commands.closeAll('r')).rejects.toThrow()
    expect(client.closeAll).not.toHaveBeenCalled()
  })

  it('批量断开中途退出，剩下的不再发', async () => {
    const release: (() => void)[] = []
    client.closeConnection = vi.fn(
      () => new Promise<{ accepted: boolean }>((ok) => release.push(() => ok({ accepted: true }))),
    )
    const session = await online()
    const done = session.commands.close('r', ['1', '2', '3', '4', '5', '6', '7'])
    expect(client.closeConnection).toHaveBeenCalledTimes(4)
    session.close()
    for (const go of release) go()
    expect(await done).toEqual({ accepted: 4, gone: 0, failed: 3 })
    expect(client.closeConnection).toHaveBeenCalledTimes(4)
  })

  it('批量断开时内核说运行换了，后面的不再发', async () => {
    client.closeConnection = vi.fn(async () => {
      throw new ApiError({ status: 409, code: 'stale_run', title: '', detail: '' })
    })
    const session = await online()
    const ids = Array.from({ length: 50 }, (_, i) => String(i))
    expect(await session.commands.close('r', ids)).toEqual({ accepted: 0, gone: 0, failed: 50 })
    expect(client.closeConnection).toHaveBeenCalledTimes(4)
    expect(session.commands.closing.value.size).toBe(0)
  })

  it('等结果时退出、换运行，不当作成功', async () => {
    const reply = { persistence: { status: 'saved', error: null } }
    client.select = vi.fn(async () => reply) as unknown as Client['select']
    const session = await online()
    const first = expect(session.commands.select('r', 'g', 'b')).rejects.toThrow()
    await flush()
    await streams[0].hello('r2')
    await first
    const second = expect(session.commands.select('r2', 'g', 'b')).rejects.toThrow()
    await flush()
    session.close()
    await second
  })

  it('切换等事件流说了才算完；响应不写进状态', async () => {
    const reply = { persistence: { status: 'saved', error: null } }
    client.select = vi.fn(async () => reply) as unknown as Client['select']
    const session = await online()
    const probe = { requested: '0', completed: '0', last_result: null }
    const group = { id: 'g', tag: 'g', type: 'selector', selected: 'a', members: [], probe, ui: null }
    await streams[0].send('group', { run_id: 'r', group }, 'a')
    const done = session.commands.select('r', 'g', 'b')
    await flush()
    expect(session.commands.selecting.value.get('g')).toBe('b')
    expect(session.policy.value.groups[0].selected).toBe('a')
    await streams[0].send('group', { run_id: 'r', group: { ...group, selected: 'b' } }, 'b')
    expect(await done).toEqual(reply.persistence)
    expect(session.commands.selecting.value.size).toBe(0)
  })

  it('测一个成员：等它自己的进度，和整组的分开；还在要的时候不重复要', async () => {
    const progress = (requested: string) => ({ requested, completed: '0', last_result: null })
    const member = { id: 'a', tag: 'a', type: 'direct', state: 'unknown', delay_ms: null, error: null }
    const group = (whole: string, single: string | null) => ({
      id: 'g',
      tag: 'g',
      type: 'selector',
      selected: 'a',
      members: [{ ...member, probe: single && progress(single) }],
      probe: progress(whole),
      ui: null,
    })
    const ask = vi.fn(async () => ({ run_id: 'r', group: group('0', '1') }))
    client.probe = ask as unknown as Client['probe']
    const session = await online()
    await streams[0].send('group', { run_id: 'r', group: group('0', null) }, 'a')
    const done = session.commands.probe('r', 'g', 'a')
    await session.commands.probe('r', 'g', 'a')
    expect(ask).toHaveBeenCalledTimes(1)
    const { probing } = session.commands
    expect([...probing.value]).toEqual([probeKey('g', 'a')])
    // 整组的进度不算数
    await streams[0].send('group', { run_id: 'r', group: group('1', null) }, 'b')
    expect(probing.value.size).toBe(1)
    await streams[0].send('group', { run_id: 'r', group: group('1', '1') }, 'c')
    await done
    expect(probing.value.size).toBe(0)
    expect(isProbing(session.policy.value.groups[0].members[0])).toBe(true)
  })

  it('更新规则集：等事件流说了才算完，换了运行就清掉', async () => {
    const set = { id: 'a', updating: false } as RuleSet
    const reply = vi.fn(async () => ({ rule_sets: [{ ...set, updating: true }] }))
    client.updateRuleSets = reply
    const session = make()
    session.start()
    await flush()
    await streams[0].hello('r')
    await streams[0].send('rule-sets', { run_id: 'r', rule_sets: [set] }, '1')
    const done = session.commands.updateRuleSets('r', ['a'], false)
    await flush()
    expect(reply).toHaveBeenCalledWith('r', 'a', expect.anything())
    expect(session.commands.updatingRuleSets.value).toEqual(new Set(['a']))
    expect(session.ruleSets.value).toEqual([set])
    await streams[0].send('rule-sets', { run_id: 'r', rule_sets: [{ ...set, updating: true }] }, '2')
    await done
    expect(session.commands.updatingRuleSets.value.size).toBe(0)
    expect(session.ruleSets.value?.[0].updating).toBe(true)
    await streams[0].hello('r2')
    expect(session.ruleSets.value).toBeNull()
  })
})
