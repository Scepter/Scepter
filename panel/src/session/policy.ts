import type { Group, Member, Mode } from '../api/types'
import { Store } from './store'

export interface PolicyState {
  mode: Mode | null
  /** 按配置里的顺序。 */
  groups: Group[]
  /** 分组都在了没有。事件流一帧一个分组，不说有几个，所以要读一次完整的。 */
  loaded: boolean
}

const EMPTY: PolicyState = { mode: null, groups: [], loaded: false }

/**
 * 出站模式和分组，只认事件流。
 *
 * 写请求的响应不写进来：响应和事件走两条连接，而且服务端把很快的几次变化合成一帧——
 * 我们切到 B、别人马上切回 A，和上一帧一样就不发了，照响应写就会一直停在 B。
 */
export class PolicyStore extends Store<PolicyState> {
  constructor() {
    super(EMPTY)
  }

  clear(): void {
    this.set(EMPTY)
  }

  applyMode(mode: Mode): void {
    this.set({ ...this.value, mode })
  }

  applyGroup(group: Group): void {
    const { groups } = this.value
    const index = groups.findIndex((g) => g.id === group.id)
    this.set({
      ...this.value,
      groups: index < 0 ? [...groups, group] : groups.with(index, group),
    })
  }

  /** `GET /v1/groups` 的结果：补上还没到的，定下顺序。事件流已经给过的以事件流为准。 */
  applyCatalog(groups: Group[]): void {
    const known = new Map(this.value.groups.map((g) => [g.id, g]))
    this.set({
      ...this.value,
      groups: groups.map((g) => known.get(g.id) ?? g),
      loaded: true,
    })
  }
}

/** 分组在测一轮，或者成员在单独测。 */
export function isProbing({ probe }: Pick<Group | Member, 'probe'>): boolean {
  return !!probe && BigInt(probe.requested) > BigInt(probe.completed)
}
