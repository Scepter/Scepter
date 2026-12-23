import type { LogLevel, LogPage, LogRecord } from '../api/types'
import { Store } from './store'

const LIMIT = 5000

export interface LogEntry extends LogRecord {
  /** 这一条前面有日志已经被挤掉了，没读到。 */
  gapBefore: boolean
}

export interface LogsState {
  entries: LogEntry[]
  /** 来过一帧没有。不看 `more`：最后几页都被级别滤掉时，服务端不发空帧。 */
  loaded: boolean
  /** 这些是哪个进程、按哪个级别滤的。换级别时在新的到之前还是旧的，界面上不显示。 */
  process: string | null
  level: LogLevel | null
}

const EMPTY: LogsState = { entries: [], loaded: false, process: null, level: null }

export class LogsStore extends Store<LogsState> {
  /** 有断档，但那一页没有记录（都被级别滤掉了）：记到下一条上。 */
  private gap = false

  constructor() {
    super(EMPTY)
  }

  clear(): void {
    this.gap = false
    this.set(EMPTY)
  }

  apply(page: LogPage, level: LogLevel): void {
    if (page.reset) this.gap = false
    const kept = page.reset ? [] : this.value.entries
    if (page.gap) this.gap = true
    const added = page.records.map((record): LogEntry => {
      const gapBefore = this.gap
      this.gap = false
      return { ...record, gapBefore }
    })
    if (added.length === 0 && !page.reset && this.value.loaded) return
    const entries = kept.concat(added)
    this.set({
      entries: entries.length > LIMIT ? entries.slice(entries.length - LIMIT) : entries,
      loaded: true,
      process: page.process_id,
      level,
    })
  }
}
