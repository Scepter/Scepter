import type { Decimal } from '../api/types'

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB']

/** 没有的、不知道的量。不能写成 0。 */
export const UNKNOWN = '—'

/** 字节数，1024 进位。 */
export function bytes(value: number | Decimal): string {
  const [number, unit] = bytesParts(value)
  return `${number} ${unit}`
}

export function bytesParts(value: number | Decimal): [string, string] {
  // 显示只要三四位有效数字，64 位整数转成双精度足够
  let n = Number(value)
  let unit = 0
  // 999.5 起进位，免得写出 1023 KB 这样四位的数
  while (n >= 999.5 && unit < UNITS.length - 1) {
    n /= 1024
    unit += 1
  }
  const digits = unit === 0 || n >= 99.95 ? 0 : 1
  return [n.toFixed(digits), UNITS[unit]]
}

/** 速度：字节每秒。null 是不知道。 */
export function rate(value: number | null): string {
  return value === null ? UNKNOWN : `${bytes(value)}/s`
}

export function count(value: number | Decimal): string {
  return BigInt(value).toLocaleString('en-US')
}

/** 连接开了多久：`4:12`、`1:20:44`、`3 天 4 时`。 */
export function duration(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000))
  const days = Math.floor(total / 86400)
  const hours = Math.floor((total % 86400) / 3600)
  if (days > 0) return `${days} 天 ${hours} 时`
  const minutes = Math.floor((total % 3600) / 60)
  const seconds = String(total % 60).padStart(2, '0')
  if (hours > 0) return `${hours}:${String(minutes).padStart(2, '0')}:${seconds}`
  return `${minutes}:${seconds}`
}

/** 多久以前：`刚刚`、`5 分钟前`、`3 小时前`、`2 天前`。 */
export function ago(ms: number): string {
  const minutes = Math.floor(ms / 60_000)
  if (minutes < 1) return '刚刚'
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  return hours < 24 ? `${hours} 小时前` : `${Math.floor(hours / 24)} 天前`
}

/** 间隔：整天、整小时的写短，别的写到分钟。 */
export function interval(seconds: number): string {
  const minutes = Math.round(seconds / 60)
  if (minutes % 1440 === 0) return `${minutes / 1440} 天`
  if (minutes % 60 === 0) return `${minutes / 60} 小时`
  return `${minutes} 分钟`
}

function two(n: number): string {
  return String(n).padStart(2, '0')
}

/** 墙钟的时分秒，本地时区。 */
export function clock(at: number): string {
  const date = new Date(at)
  return `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`
}

export function clockMillis(at: number): string {
  return `${clock(at)}.${String(new Date(at).getMilliseconds()).padStart(3, '0')}`
}

/** 不是今天的带上日期。 */
export function dateTime(at: number, now = Date.now()): string {
  const date = new Date(at)
  const time = clock(at)
  if (date.toDateString() === new Date(now).toDateString()) return time
  return `${date.getMonth() + 1} 月 ${date.getDate()} 日 ${time}`
}
