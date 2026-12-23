import type { Decimal, Traffic } from '../api/types'
import { Store } from './store'

/** 内核留多少秒，图就画多少秒。 */
export const WINDOW = 120

export interface TrafficState {
  /** 有数据的秒是 `[from, to)`；`from` 之前的不知道，不是 0。 */
  from: number
  to: number
  /** 和 `[from, to)` 一一对应，每秒的字节数。 */
  upload: number[]
  download: number[]
  uploadTotal: Decimal
  downloadTotal: Decimal
  connections: number
}

export class TrafficStore extends Store<TrafficState | null> {
  constructor() {
    super(null)
  }

  clear(): void {
    this.set(null)
  }

  apply(frame: Traffic): void {
    const last = this.value
    // 正常情况下不是 reset 就一定接得上；接不上时只信这一帧
    const joins = !frame.reset && last !== null && frame.from === last.to
    const upload = joins ? last.upload.slice() : []
    const download = joins ? last.download.slice() : []
    const start = joins ? last.from : frame.from
    const base = upload.length
    for (let second = frame.from; second < frame.to; second += 1) {
      upload.push(0)
      download.push(0)
    }
    for (const [second, up, down] of frame.buckets) {
      const index = base + second - frame.from
      if (index < base || index >= upload.length) continue
      upload[index] = up
      download[index] = down
    }
    const extra = Math.max(0, upload.length - WINDOW)
    this.set({
      from: start + extra,
      to: frame.to,
      upload: upload.slice(extra),
      download: download.slice(extra),
      uploadTotal: frame.upload,
      downloadTotal: frame.download,
      connections: frame.connections,
    })
  }
}
