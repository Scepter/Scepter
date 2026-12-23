import { describe, expect, it } from 'vitest'
import type { Connection, ConnectionPage, Counters, Group, LogPage, Traffic } from '../api/types'
import { staleAfterSelect } from './commands'
import { ConnectionsStore } from './connections'
import { LogsStore } from './logs'
import { PolicyStore } from './policy'
import { RatesStore } from './rates'
import { TrafficStore } from './traffic'

function group(id: string, selected: string): Group {
  return {
    id,
    tag: id,
    type: 'selector',
    selected,
    members: [],
    probe: { requested: '0', completed: '0', last_result: null },
    ui: null,
  }
}

function connection(id: string, over: Partial<Connection> = {}): Connection {
  return {
    id,
    network: 'tcp',
    inbound: 'in',
    source: '127.0.0.1:1',
    destination: 'example.com:443',
    echo_id: null,
    domain: null,
    domain_source: null,
    override: null,
    resolved: null,
    rule: null,
    chain: [],
    via: [],
    upload: '0',
    download: '0',
    started_at: Number(id),
    phase: 'active',
    ended_at: null,
    reason: null,
    error: null,
    ...over,
  }
}

function page(connections: Connection[], over: Partial<ConnectionPage> = {}): ConnectionPage {
  return {
    run_id: 'r',
    reset: false,
    connections,
    next: '',
    more: false,
    gap: false,
    sampled_ms: 0,
    ...over,
  }
}

describe('PolicyStore', () => {
  it('目录定顺序、补没到的，不盖掉事件给过的', () => {
    const store = new PolicyStore()
    store.applyGroup(group('b', 'new'))
    store.applyCatalog([group('a', 'x'), group('b', 'old')])
    expect(store.value.groups.map((g) => [g.id, g.selected])).toEqual([
      ['a', 'x'],
      ['b', 'new'],
    ])
  })
})

describe('ConnectionsStore', () => {
  it('打开、更新、关闭', () => {
    const store = new ConnectionsStore()
    store.apply(page([connection('1'), connection('2')], { reset: true }))
    expect(store.value.active.map((c) => c.id)).toEqual(['2', '1'])
    store.apply(page([connection('1', { phase: 'closed' })]))
    expect(store.value.active.map((c) => c.id)).toEqual(['2'])
    expect(store.value.closed.map((c) => c.id)).toEqual(['1'])
  })

  it('空的 reset 也清空', () => {
    const store = new ConnectionsStore()
    store.apply(page([connection('1')], { reset: true }))
    store.apply(page([], { reset: true }))
    expect(store.value.active).toEqual([])
  })

  it('重建几页时先不给看，读完再换；一直读不完也不会一直不给看', () => {
    const store = new ConnectionsStore()
    store.apply(page([connection('1')], { reset: true }), 0)
    store.apply(page([connection('2')], { reset: true, more: true }), 5000)
    expect(store.value.active.map((c) => c.id)).toEqual(['1'])
    store.apply(page([connection('3')], { more: true }), 6000)
    expect(store.value.active.map((c) => c.id)).toEqual(['3', '2'])
    expect(store.value.loaded).toBe(false)
    store.apply(page([]), 6100)
    expect(store.value.loaded).toBe(true)
  })

  it('中间一页说过历史不全，后面的页不把它抹掉', () => {
    const store = new ConnectionsStore()
    store.apply(page([], { reset: true, gap: true, more: true }))
    store.apply(page([]))
    expect(store.value.gap).toBe(true)
  })
})

describe('重建连接表时', () => {
  it('旧的还能看，但不算完整的名单', () => {
    const store = new ConnectionsStore()
    store.apply(page([connection('1')], { reset: true }), 0)
    store.apply(page([connection('2')], { reset: true, more: true }), 5000)
    expect(store.value).toMatchObject({ loaded: false, active: [{ id: '1' }] })
    store.apply(page([]), 5100)
    expect(store.value.loaded).toBe(true)
    // 不是重建、只是积压了几页，也一样
    store.apply(page([connection('3')], { more: true }), 5200)
    expect(store.value).toMatchObject({ loaded: false, active: [{ id: '2' }] })
  })
})

describe('staleAfterSelect', () => {
  it('只挑经过这个分组、走的不是新成员的', () => {
    const connections = [
      connection('1', { chain: ['proxy', 'hk'] }),
      connection('2', { chain: ['proxy', 'jp'] }),
      connection('3', { chain: ['final', 'proxy', 'auto', 'hk'] }),
      connection('4', { chain: ['direct'] }),
    ]
    expect(staleAfterSelect(connections, 'proxy', 'jp')).toEqual(['1', '3'])
  })
})

describe('TrafficStore', () => {
  const frame = (over: Partial<Traffic>): Traffic => ({
    run_id: 'r',
    reset: false,
    from: 0,
    to: 0,
    buckets: [],
    next: '',
    sampled_ms: 0,
    upload: '0',
    download: '0',
    connections: 0,
    ...over,
  })

  it('接着上一帧，没列出来的秒是 0', () => {
    const store = new TrafficStore()
    store.apply(frame({ reset: true, from: 10, to: 12, buckets: [[10, 1, 2]] }))
    store.apply(frame({ from: 12, to: 14, buckets: [[13, 3, 4]] }))
    expect(store.value).toMatchObject({ from: 10, upload: [1, 0, 0, 3], download: [2, 0, 0, 4] })
  })

  it('没有新的整秒时不动窗口', () => {
    const store = new TrafficStore()
    store.apply(frame({ reset: true, from: 0, to: 1, buckets: [[0, 1, 2]] }))
    store.apply(frame({ from: 1, to: 1 }))
    expect(store.value?.download).toEqual([2])
  })

  it('最多留 120 秒', () => {
    const store = new TrafficStore()
    store.apply(frame({ reset: true, from: 0, to: 120 }))
    store.apply(frame({ from: 120, to: 125 }))
    expect(store.value).toMatchObject({ from: 5, to: 125 })
    expect(store.value?.upload).toHaveLength(120)
  })
})

describe('LogsStore', () => {
  const logs = (seqs: number[], over: Partial<LogPage> = {}): LogPage => ({
    process_id: 'p',
    reset: false,
    records: seqs.map((n) => ({ seq: String(n), time_at: 0, level: 'info', message: '' })),
    next: '',
    more: false,
    gap: false,
    ...over,
  })

  it('断档标在后面第一条上，哪怕那一页是空的', () => {
    const store = new LogsStore()
    store.apply(logs([1], { reset: true }), 'info')
    store.apply(logs([], { gap: true }), 'info')
    store.apply(logs([9, 10]), 'info')
    expect(store.value.entries.map((e) => [e.seq, e.gapBefore])).toEqual([
      ['1', false],
      ['9', true],
      ['10', false],
    ])
  })

  it('还有没读完的也算读到了：后面的可能全被滤掉，不会再有帧', () => {
    const store = new LogsStore()
    store.apply(logs([], { reset: true, more: true }), 'info')
    expect(store.value.loaded).toBe(true)
  })
})

describe('RatesStore', () => {
  const read = (at: number, upload: string, download: string | null): Counters => ({
    run_id: 'r',
    sampled_ms: at,
    counters: [{ id: 'c', upload, download }],
    inactive: [],
  })

  it('两次的差除以隔的时间；读过一次还不知道', () => {
    const store = new RatesStore()
    store.apply([read(1000, '100', '0')])
    expect(store.value.get('c')).toMatchObject({ uploadRate: null, downloadRate: null })
    store.apply([read(1500, '200', '1000')])
    expect(store.value.get('c')).toMatchObject({ uploadRate: 200, downloadRate: 2000 })
  })

  it('下行没法算时上行照样算；超过 2^53 不丢精度', () => {
    const store = new RatesStore()
    store.apply([read(1000, '9007199254740993', null)])
    store.apply([read(2000, '9007199254740996', null)])
    expect(store.value.get('c')).toMatchObject({ uploadRate: 3, downloadRate: null })
  })

  it('读不到了：速度变成不知道，累计留着', () => {
    const store = new RatesStore()
    store.apply([read(1000, '0', '0')])
    store.apply([read(2000, '100', '100')])
    store.expire()
    expect(store.value.get('c')).toMatchObject({ uploadRate: null, upload: '100' })
  })

  it('隔得太久不算现在的速度', () => {
    const store = new RatesStore()
    store.apply([read(1000, '0', '0')])
    store.apply([read(60_000, '100', '100')])
    expect(store.value.get('c')?.uploadRate).toBeNull()
  })
})
