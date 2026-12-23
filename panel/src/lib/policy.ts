import type { Group, Member } from '../api/types'

export type Groups = ReadonlyMap<string, Group>

export function byTag(groups: Group[]): Groups {
  return new Map(groups.map((g) => [g.tag, g]))
}

const TYPES: Record<string, string> = {
  selector: '手动选择',
  'url-test': '自动测速',
  fallback: '自动回退',
  'load-balance': '负载均衡',
}

/** 分组的种类。不认识的写原文。 */
export function typeName(type: string): string {
  return TYPES[type] ?? type
}

export function selectedMember(group: Group): Member | null {
  return group.members.find((m) => m.id === group.selected) ?? null
}

/** 现在经过哪些成员，从直接成员到节点。走到负载均衡就停：下一次用谁还没定。 */
export function route(group: Group, groups: Groups): string[] {
  const path: string[] = []
  const seen = new Set([group.tag])
  let current: Group | undefined = group
  while (current) {
    const member = selectedMember(current)
    // 配置不允许成环；万一有，也不能转个没完
    if (!member || seen.has(member.tag)) break
    path.push(member.tag)
    seen.add(member.tag)
    current = groups.get(member.tag)
  }
  return path
}

/** 几个能用。一个都没测过是 null，不说"0 可用"。 */
export function available(group: Group): { up: number; total: number } | null {
  if (group.members.every((m) => m.state === 'unknown')) return null
  return { up: group.members.filter((m) => m.state === 'up').length, total: group.members.length }
}

export type Health =
  | { kind: 'delay'; ms: number; slow: boolean }
  | { kind: 'down'; text: string; error: string | null }
  | { kind: 'available'; up: number; total: number }
  | { kind: 'unknown' }
  /** 以后加的状态，写原文。 */
  | { kind: 'other'; text: string }

/** 比这慢的提醒一下。 */
const SLOW = 200

/** 成员在它的分组看来怎么样。 */
export function health(member: Member, groups: Groups): Health {
  const nested = groups.get(member.tag)
  // 负载均衡没有"那一个"的延迟
  if (nested?.type === 'load-balance') {
    const count = available(nested)
    return count ? { kind: 'available', ...count } : { kind: 'unknown' }
  }
  switch (member.state) {
    case 'up':
      return member.delay_ms === null
        ? { kind: 'other', text: '可用' }
        : { kind: 'delay', ms: member.delay_ms, slow: member.delay_ms > SLOW }
    case 'down':
      return {
        kind: 'down',
        // 卡片上放不下长的，放得下的（比如"超时"）直接写
        text: member.error && member.error.length <= 6 ? member.error : '失败',
        error: member.error,
      }
    case 'unknown':
      return { kind: 'unknown' }
    default:
      return { kind: 'other', text: member.state }
  }
}

/** 能用的按延迟，然后是没测过的，最后是不能用的。同样的保持配置里的顺序。 */
export function sortByDelay(members: Member[]): Member[] {
  const rank = (m: Member) =>
    m.state === 'up' ? (m.delay_ms ?? 1e8) : m.state === 'down' ? 1e10 : 1e9
  return members.toSorted((a, b) => rank(a) - rank(b))
}
