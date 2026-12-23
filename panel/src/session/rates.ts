import type { Client } from '../api/client'
import type { Connection, Counters, Decimal } from '../api/types'
import { Store } from './store'

/** 接口一次最多问几条。 */
const BATCH = 64
const INTERVAL = 1000
/** 两次读数隔得太久（在后台、断线）：平均下来不是"现在"的速度。 */
const STALE = 5000

export interface Reading {
  upload: Decimal
  download: Decimal | null
  /** 字节每秒。null 是不知道：只读到过一次，或者没法按这条连接算。 */
  uploadRate: number | null
  downloadRate: number | null
}

interface Sample extends Reading {
  at: number
}

/**
 * 看得见的连接此刻的计数和速度。接口不给所有连接的计数，所以只问正在看的：
 * 每秒问一次，用两次的差算速度。
 */
export class RatesStore extends Store<ReadonlyMap<string, Reading>> {
  private timer: ReturnType<typeof setTimeout> | undefined

  constructor() {
    super(new Map<string, Sample>())
  }

  /**
   * 每秒问一次，直到 `signal`。`visible` 给出此刻看得见的。
   * 出错就等下一次：断线由事件流去发现。
   */
  async run(
    client: Client,
    runId: string,
    visible: () => Connection[],
    signal: AbortSignal,
  ): Promise<void> {
    signal.addEventListener('abort', () => this.expire())
    while (!signal.aborted) {
      const ids = [...new Set(visible().filter((c) => c.phase !== 'closed').map((c) => c.id))]
      if (ids.length > 0 && !document.hidden) {
        const batches: string[][] = []
        for (let i = 0; i < ids.length; i += BATCH) batches.push(ids.slice(i, i + BATCH))
        try {
          const replies = await Promise.all(batches.map((b) => client.counters(runId, b, signal)))
          if (signal.aborted) return
          this.apply(replies)
        } catch {
          // 下一次再问
        }
      }
      await new Promise((resolve) => setTimeout(resolve, INTERVAL))
    }
  }

  /** 停下来、一直读不到时，手上的速度不再是"现在"的。累计还能看。 */
  expire(): void {
    clearTimeout(this.timer)
    if ([...this.value.values()].every((r) => r.uploadRate === null && r.downloadRate === null)) return
    this.set(
      new Map([...this.value].map(([id, r]) => [id, { ...r, uploadRate: null, downloadRate: null }])),
    )
  }

  apply(replies: Counters[]): void {
    // 另外计时：下一次请求可能挂着很久不回
    clearTimeout(this.timer)
    this.timer = setTimeout(() => this.expire(), STALE)
    const last = this.value as ReadonlyMap<string, Sample>
    // 只留这一次问到的：滚出去的不留，再滚回来时从头算
    const next = new Map<string, Sample>()
    for (const { sampled_ms: at, counters } of replies) {
      for (const { id, upload, download } of counters) {
        const before = last.get(id)
        const span = before ? at - before.at : 0
        const speed = (now: Decimal | null, then: Decimal | null | undefined) => {
          if (now === null || then == null || span <= 0 || span > STALE) return null
          const bytes = Number(BigInt(now) - BigInt(then))
          return bytes < 0 ? null : (bytes * 1000) / span
        }
        next.set(id, {
          at,
          upload,
          download,
          uploadRate: speed(upload, before?.upload),
          downloadRate: speed(download, before?.download),
        })
      }
    }
    this.set(next)
  }
}
