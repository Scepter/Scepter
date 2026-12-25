import { describe, expect, it } from 'vitest'
import { parseEndpoint } from '../api/client'
import { FrameParser } from '../api/sse'
import type { Connection, Group, Member } from '../api/types'
import { href, parseRoute, type Route } from '../shared/router'
import { niceScale } from './chart'
import { target } from './connection'
import { ago, bytes, duration, interval } from './format'
import { byTag, memberProbe } from './policy'

describe('FrameParser', () => {
  it('切在哪里都一样，跳过保活', () => {
    const text = 'event: mode\nid: 7\ndata: {"a":1}\n\n: keepalive\n\nevent: x\r\ndata: 1\r\ndata: 2\r\n\r\n'
    const frames = [
      { event: 'mode', id: '7', data: '{"a":1}' },
      { event: 'x', id: null, data: '1\n2' },
    ]
    for (let size = 1; size <= text.length; size += 1) {
      const parser = new FrameParser()
      const got = []
      for (let i = 0; i < text.length; i += size) got.push(...parser.push(text.slice(i, i + size)))
      expect(got).toEqual(frames)
    }
  })
})

describe('router', () => {
  it('写出去再读回来是同一个', () => {
    const routes: Route[] = [
      { page: 'groups', group: null },
      { page: 'rule-sets' },
      { page: 'groups', group: 'a/b 中文?#%' },
      { page: 'connections', tab: 'active', connection: null, via: null },
      { page: 'connections', tab: 'closed', connection: 'run-17', via: 'a&b' },
      { page: 'logs' },
      { page: 'diagnostics' },
    ]
    for (const route of routes) expect(parseRoute(href(route))).toEqual(route)
  })

  it('空的、坏的回到策略页', () => {
    expect(parseRoute('')).toEqual({ page: 'groups', group: null })
    expect(parseRoute('#/nope/x')).toEqual({ page: 'groups', group: null })
    expect(parseRoute('#/groups/%E0%A4%A')).toEqual({ page: 'groups', group: null })
  })
})

describe('memberProbe', () => {
  const member = (tag: string, over: Partial<Member> = {}): Member => ({
    id: tag,
    tag,
    type: 'direct',
    state: 'unknown',
    delay_ms: null,
    error: null,
    probe: null,
    ...over,
  })
  const group = (tag: string, type: string, members: Member[]): Group => ({
    id: tag,
    tag,
    type,
    selected: null,
    members,
    probe: { requested: '0', completed: '0', last_result: null },
    ui: null,
  })
  const balance = member('lb', { type: 'load-balance' })
  const outer = group('g', 'selector', [member('a'), balance])
  const nested = group('lb', 'load-balance', [member('a')])

  it('节点测它自己，负载均衡测它那一组', () => {
    const groups = byTag([outer, nested])
    expect(memberProbe(outer, outer.members[0], groups)).toEqual({ group: outer, member: outer.members[0] })
    expect(memberProbe(outer, balance, groups)).toEqual({ group: nested, member: null })
  })

  it('负载均衡那一组还没到、旧内核不能单独测：不给点', () => {
    expect(memberProbe(outer, balance, byTag([outer]))).toBeNull()
    expect(memberProbe(outer, member('a', { probe: undefined }), byTag([outer]))).toBeNull()
  })
})

describe('parseEndpoint', () => {
  it.each([
    ['127.0.0.1:9090', 'http://127.0.0.1:9090'],
    [' http://[::1]:9090/ ', 'http://[::1]:9090'],
    ['https://a.example/scepter/', 'https://a.example/scepter'],
    ['', null],
    ['ftp://a', null],
    ['http://user:pw@a', null],
  ])('%s', (text, expected) => expect(parseEndpoint(text)).toBe(expected))
})

describe('target', () => {
  const at = (over: Partial<Connection>) =>
    target({ network: 'tcp', domain: 'a.com', destination: '', ...over } as Connection)
  it('域名接上原来的端口', () => {
    expect(at({ destination: '198.18.0.1:443' })).toBe('a.com:443')
    expect(at({ destination: '[2001:db8::1]:53' })).toBe('a.com:53')
    expect(at({ network: 'icmp', destination: '2001:db8::1' })).toBe('a.com')
    expect(at({ domain: null, destination: 'b.com:80' })).toBe('b.com:80')
  })
})

describe('format', () => {
  it('字节', () => {
    expect(bytes(0)).toBe('0 B')
    expect(bytes(999)).toBe('999 B')
    expect(bytes(1023)).toBe('1.0 KB')
    expect(bytes('18446744073709551615')).toBe('16.0 EB')
  })
  it('时长', () => {
    expect(duration(252_000)).toBe('4:12')
    expect(duration(4_844_000)).toBe('1:20:44')
    expect(duration(3 * 86_400_000)).toBe('3 天 0 时')
  })
})

describe('niceScale', () => {
  it.each([0, 1, 5000, 1e6, 12.4 * 1024 * 1024, 1e12])('%d 有三到六条线，装得下', (max) => {
    const { top, step } = niceScale(max)
    expect(top).toBeGreaterThanOrEqual(max)
    expect(Number.isInteger(top / step)).toBe(true)
    expect(top / step).toBeLessThanOrEqual(5)
  })
})

describe('时间', () => {
  it('多久以前、间隔', () => {
    const minute = 60_000
    expect([-5000, 59_000, minute, 61 * minute, 49 * 60 * minute].map(ago)).toEqual([
      '刚刚',
      '刚刚',
      '1 分钟前',
      '1 小时前',
      '2 天前',
    ])
    expect([86400, 7200, 5400].map(interval)).toEqual(['1 天', '2 小时', '90 分钟'])
  })
})
