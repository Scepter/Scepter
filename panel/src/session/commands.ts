import { ApiError } from '../api/client'
import type { Connection, Group, ModeName, Persistence } from '../api/types'
import type { Session } from './session'
import { Store } from './store'

/** 关一批连接时同时发几个请求。浏览器对一个来源只有 6 条连接，还要留给别的。 */
const PARALLEL = 4
/** 命令成了以后，最多等这么久看到事件流里的结果。分组的变化最密 500 毫秒一轮。 */
const SETTLE = 1500

export interface CloseResult {
  accepted: number
  /** 已经不在了。 */
  gone: number
  failed: number
}

/** 命令是对着某一次运行下的，现在不是那一次了（或者没连着）。没有发出去。 */
export class NotRunning extends Error {
  override name = 'NotRunning'
}

/**
 * 对内核下命令，和还没有结果的命令。
 *
 * 每个命令都写明对着哪一次运行（界面上给出这个操作时的那一次），换了就不执行，也不重做。
 * 不抢先改界面上的状态，等事件流说了算。会话关了，在途的取消，排着队的不再发。
 */
export class Commands {
  /** 正在切换到哪个模式。 */
  readonly settingMode = new Store<ModeName | null>(null)
  /** 正在切换的分组 → 要切到的成员。 */
  readonly selecting = new Store<ReadonlyMap<string, string>>(new Map())
  /** 要了测速、还没在 `probe` 里看到的，见 {@link probeKey}。 */
  readonly probing = new Store<ReadonlySet<string>>(new Set())
  /** 要求更新、还没在事件流里看到的规则集。 */
  readonly updatingRuleSets = new Store<ReadonlySet<string>>(new Set())
  /** 请求关闭、还没看到关了的连接。 */
  readonly closing = new Store<ReadonlySet<string>>(new Set())

  private readonly session: Session
  /** 换一次运行加一：旧运行的命令收尾时不能动新运行的状态。 */
  private epoch = 0
  /** 每个分组切过几次。 */
  private readonly selections = new Map<string, number>()

  constructor(session: Session) {
    this.session = session
    session.connections.subscribe(() => this.settleClosing())
  }

  /** 运行换了，之前的命令都不用等了。 */
  reset(): void {
    this.epoch += 1
    this.settingMode.set(null)
    this.selecting.set(new Map())
    this.probing.set(new Set())
    this.updatingRuleSets.set(new Set())
    this.closing.set(new Set())
  }

  /** 这个分组第几次切换。之前那次给出的「断开旧连接」在又切过以后就不算数了。 */
  selection(group: string): number {
    return this.selections.get(group) ?? 0
  }

  async setMode(run: string, mode: ModeName): Promise<Persistence> {
    this.check(run)
    const { epoch } = this
    this.settingMode.set(mode)
    try {
      const reply = await this.session.client.setMode(run, mode, this.session.signal)
      await this.settled(epoch, () => this.session.policy.value.mode?.mode === mode)
      return reply.persistence
    } finally {
      if (epoch === this.epoch) this.settingMode.set(null)
    }
  }

  async select(run: string, group: string, member: string): Promise<Persistence> {
    this.check(run)
    const { epoch } = this
    this.selections.set(group, this.selection(group) + 1)
    this.selecting.set(new Map(this.selecting.value).set(group, member))
    try {
      const reply = await this.session.client.select(run, group, member, this.session.signal)
      await this.settled(epoch, () => this.group(group)?.selected === member)
      return reply.persistence
    } finally {
      if (epoch === this.epoch) {
        const next = new Map(this.selecting.value)
        next.delete(group)
        this.selecting.set(next)
      }
    }
  }

  /** 测一轮分组；给了 `member` 就只测这一个成员。同一个已经在要了就不再要。 */
  async probe(run: string, group: string, member: string | null): Promise<void> {
    this.check(run)
    const { epoch } = this
    const key = probeKey(group, member)
    if (this.probing.value.has(key)) return
    const requested = (from: Group | undefined) => {
      const target = member === null ? from : from?.members.find((m) => m.id === member)
      return BigInt(target?.probe?.requested ?? 0)
    }
    this.probing.set(new Set(this.probing.value).add(key))
    try {
      const reply = await this.session.client.probe(run, group, member, this.session.signal)
      const mine = requested(reply.group)
      await this.settled(epoch, () => requested(this.group(group)) >= mine)
    } finally {
      if (epoch === this.epoch) this.probing.set(without(this.probing.value, [key]))
    }
  }

  /** 更新规则集，给出的 `ids` 是要更新的那些；`all` 时一次要求全部。受理就算完，进度和结果看 `ruleSets`。 */
  async updateRuleSets(run: string, ids: string[], all: boolean): Promise<void> {
    this.check(run)
    const { epoch } = this
    const { ruleSets, client, signal } = this.session
    const before = ruleSets.value
    this.updatingRuleSets.set(new Set([...this.updatingRuleSets.value, ...ids]))
    try {
      await client.updateRuleSets(run, all ? null : ids[0], signal)
      await this.settled(epoch, () => ruleSets.value !== before, ruleSets)
    } finally {
      if (epoch === this.epoch) {
        this.updatingRuleSets.set(without(this.updatingRuleSets.value, ids))
      }
    }
  }

  async closeAll(run: string): Promise<number> {
    this.check(run)
    return (await this.session.client.closeAll(run, this.session.signal)).accepted_count
  }

  /** 逐条关。中途换了运行、断线、退出时，剩下的不再发。 */
  async close(run: string, ids: string[]): Promise<CloseResult> {
    this.check(run)
    const { epoch } = this
    const { signal } = this.session
    const result: CloseResult = { accepted: 0, gone: 0, failed: 0 }
    const queue = ids.slice()
    this.closing.set(new Set([...this.closing.value, ...ids]))
    const alive = () =>
      !signal.aborted && epoch === this.epoch && this.session.link.value.state === 'online'
    let refused = false
    const worker = async () => {
      while (queue.length > 0 && !refused && alive()) {
        const id = queue.shift()!
        try {
          await this.session.client.closeConnection(run, id, signal)
          result.accepted += 1
        } catch (error) {
          if (epoch === this.epoch) this.closing.set(without(this.closing.value, [id]))
          if (error instanceof ApiError && error.status === 404) result.gone += 1
          else result.failed += 1
          // 运行已经换了，后面的也一样；事件流可能还没告诉我们
          if (error instanceof ApiError && (error.status === 409 || error.status === 503)) refused = true
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(PARALLEL, ids.length) }, worker))
    result.failed += queue.length
    if (epoch === this.epoch) {
      this.closing.set(without(this.closing.value, queue))
      // 关闭的事件可能比回复先到
      this.settleClosing()
    }
    return result
  }

  private check(run: string): void {
    const { state, run: current } = this.session.link.value
    if (this.session.signal.aborted || state !== 'online' || current !== run) throw new NotRunning()
  }

  private group(id: string) {
    return this.session.policy.value.groups.find((g) => g.id === id)
  }

  /**
   * 等事件流里看到结果：先收起转圈、再过一会才变，会闪一下旧的。等不到也算完，状态以事件流为准。
   * 退出了、换了运行就抛 `AbortError`：结果已经没有人要了，不能再弹提示。
   */
  private settled(
    epoch: number,
    seen: () => boolean,
    store: Pick<Store<unknown>, 'subscribe'> = this.session.policy,
  ): Promise<void> {
    const { signal } = this.session
    return new Promise((resolve, reject) => {
      const finish = () => {
        clearTimeout(timer)
        unsubscribe()
        signal.removeEventListener('abort', check)
        if (signal.aborted || epoch !== this.epoch) reject(new DOMException('会话换了', 'AbortError'))
        else resolve()
      }
      const check = () => {
        if (signal.aborted || epoch !== this.epoch || seen()) finish()
      }
      const timer = setTimeout(finish, SETTLE)
      const unsubscribe = store.subscribe(check)
      signal.addEventListener('abort', check)
      check()
    })
  }

  private settleClosing(): void {
    if (this.closing.value.size === 0) return
    const { active, closed, loaded } = this.session.connections.value
    // 表在重建时，没看到不等于关了：只认明确的关闭记录
    const ids = new Set((loaded ? active : closed).map((c) => c.id))
    const over = [...this.closing.value].filter((id) => ids.has(id) !== loaded)
    if (over.length > 0) this.closing.set(without(this.closing.value, over))
  }
}

/** `probing` 里的键。整个分组和它的每个成员各算各的；tag 里没有 NUL。 */
export function probeKey(group: string, member: string | null): string {
  return member === null ? group : `${group}\0${member}`
}

function without(set: ReadonlySet<string>, ids: string[]): ReadonlySet<string> {
  const next = new Set(set)
  for (const id of ids) next.delete(id)
  return next
}

/** 哪些活跃的连接经过这个分组、走的却不是 `member`。 */
export function staleAfterSelect(
  connections: Connection[],
  group: string,
  member: string,
): string[] {
  return connections
    .filter(({ chain }) => {
      const at = chain.indexOf(group)
      return at >= 0 && at + 1 < chain.length && chain[at + 1] !== member
    })
    .map((c) => c.id)
}
