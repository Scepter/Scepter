/** 纵轴的上限和刻度间隔：不小于 `max` 的整齐的数，三四格。按 1024 进位，刻度写出来是整的。 */
export function niceScale(max: number): { top: number; step: number } {
  // 没有流量时也有一条像样的轴
  const target = Math.max(max, 4096) / 4
  let unit = 1
  while (target >= unit * 1024) unit *= 1024
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000].find((n) => n * unit >= target)
  const chosen = step === undefined ? 1024 * unit : step * unit
  return { top: Math.ceil(Math.max(max, 1) / chosen) * chosen, step: chosen }
}
