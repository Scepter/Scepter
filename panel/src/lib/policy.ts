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

/** 成员是负载均衡：看的、测的都是它自己那一组，不是父组给它测的那一个节点。 */
function balanced(member: Member): boolean {
  return member.type === 'load-balance'
}

/** 成员在它的分组看来怎么样。 */
export function health(member: Member, groups: Groups): Health {
  // 负载均衡没有"那一个"的延迟
  if (balanced(member)) {
    const nested = groups.get(member.tag)
    const count = nested && available(nested)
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

/** 测什么：整个分组，或者分组里的一个成员。 */
export interface ProbeTarget {
  group: Group
  member: Member | null
}

/**
 * 点一个成员的延迟时测什么，现在测不了是 `null`。
 * 负载均衡显示的是它自己有几个能用（见 {@link health}），所以测它那一组。
 */
export function memberProbe(group: Group, member: Member, groups: Groups): ProbeTarget | null {
  if (balanced(member)) {
    const nested = groups.get(member.tag)
    return nested ? { group: nested, member: null } : null
  }
  return member.probe === undefined ? null : { group, member }
}

/** 能用的按延迟，然后是没有延迟的（没测过、负载均衡），最后是不能用的。同样的保持配置里的顺序。 */
export function sortByDelay(members: Member[]): Member[] {
  const rank = (m: Member) =>
    balanced(m) ? 1e9 : m.state === 'up' ? (m.delay_ms ?? 1e8) : m.state === 'down' ? 1e10 : 1e9
  return members.toSorted((a, b) => rank(a) - rank(b))
}
