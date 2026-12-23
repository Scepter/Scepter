import type { Connection, ConnectionPage } from '../api/types'
import { Store } from './store'

/** 关闭的最多留几条，和内核在桌面、路由器上留的一样多。 */
export const HISTORY = 4096
/** 积压很多页时，最久多久给界面看一次。 */
const PUBLISH_EVERY = 1000

export interface ConnectionsState {
  /** 新开的在前。 */
  active: Connection[]
  /** 刚关的在前。 */
  closed: Connection[]
  /** 更早的关闭记录不全。 */
  gap: boolean
  /** 读到最新了没有。没有时不能说"没有连接"，也不能拿它当完整的名单。 */
  loaded: boolean
}

const EMPTY: ConnectionsState = { active: [], closed: [], gap: false, loaded: false }

/**
 * 连接表。一帧是一页变化：`reset` 时丢掉手上的表重建，`more` 时后面马上还有。
 * 攒到读完、或者满一秒才给界面看：重建要好几页，不会先变空再长回来；一直追不上时界面也还在动。
 */
export class ConnectionsStore extends Store<ConnectionsState> {
  private active = new Map<string, Connection>()
  private closed = new Map<string, Connection>()
  private gap = false
  private published = 0

  constructor() {
    super(EMPTY)
  }

  clear(): void {
    this.active.clear()
    this.closed.clear()
    this.gap = false
    this.set(EMPTY)
  }

  apply(page: ConnectionPage, now = Date.now()): void {
    if (page.reset) {
      this.active.clear()
      this.closed.clear()
      this.gap = false
      // 从这一刻算起：几页就能读完时，不先给界面看半张表，旧的再留一会，但不算完整的名单了
      this.published = now
    }
    if (page.gap) this.gap = true
    for (const connection of page.connections) {
      const { id } = connection
      if (connection.phase === 'closed') {
        this.active.delete(id)
        // 重新放到最后：先关的先丢
        this.closed.delete(id)
        this.closed.set(id, connection)
      } else {
        this.active.set(id, connection)
      }
    }
    for (const id of this.closed.keys()) {
      if (this.closed.size <= HISTORY) break
      this.closed.delete(id)
      this.gap = true
    }
    if (page.more && now - this.published < PUBLISH_EVERY) {
      if (this.value.loaded) this.set({ ...this.value, loaded: false })
      return
    }
    this.published = now
    this.set({
      active: [...this.active.values()].sort((a, b) => b.started_at - a.started_at),
      closed: [...this.closed.values()].reverse(),
      gap: this.gap,
      loaded: !page.more,
    })
  }
}
