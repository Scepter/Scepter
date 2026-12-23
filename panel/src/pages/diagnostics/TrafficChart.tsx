import { useLayoutEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react'
import { niceScale } from '../../lib/chart'
import { rate } from '../../lib/format'
import { WINDOW, type TrafficState } from '../../session/traffic'
import css from './TrafficChart.module.css'

const HEIGHT = 240
const LEFT = 72
const RIGHT = 8
const TOP = 10
const BOTTOM = 26

/** 最近 120 秒每秒的上下行。不知道的部分留空，不画成 0。 */
export function TrafficChart({ traffic }: { traffic: TrafficState }) {
  const root = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(0)
  /** 指着哪一秒，用离现在多少秒记：图在走，指着的位置不动。 */
  const [ago, setAgo] = useState<number | null>(null)

  useLayoutEffect(() => {
    const element = root.current!
    const observer = new ResizeObserver(() => setWidth(element.clientWidth))
    observer.observe(element)
    setWidth(element.clientWidth)
    return () => observer.disconnect()
  }, [])

  const { upload, download } = traffic
  const { top, step } = niceScale(Math.max(...upload, ...download, 0))
  const inner = Math.max(0, width - LEFT - RIGHT)
  const base = HEIGHT - BOTTOM
  const x = (secondsAgo: number) => LEFT + inner * (1 - secondsAgo / (WINDOW - 1))
  const y = (value: number) => base - (value / top) * (base - TOP)
  const line = (values: number[]) =>
    values
      .map((v, i) => `${i === 0 ? 'M' : 'L'}${x(values.length - 1 - i).toFixed(1)},${y(v).toFixed(1)}`)
      .join('')

  const known = download.length
  const at = ago === null || known === 0 ? null : Math.min(Math.max(0, ago), known - 1)
  const ticks = Array.from({ length: Math.round(top / step) + 1 }, (_, i) => i * step)

  function onPointer(event: PointerEvent) {
    const left = root.current!.getBoundingClientRect().left
    const ratio = (event.clientX - left - LEFT) / inner
    setAgo(Math.round((1 - Math.min(1, Math.max(0, ratio))) * (WINDOW - 1)))
  }

  function onKeyDown(event: KeyboardEvent) {
    const move = { ArrowLeft: 1, ArrowRight: -1 }[event.key]
    if (move === undefined || known === 0) return
    event.preventDefault()
    setAgo(Math.min(known - 1, Math.max(0, (at ?? 0) + move)))
  }

  const reading = at === null ? null : { down: download[known - 1 - at], up: upload[known - 1 - at] }

  return (
    <div
      ref={root}
      className={css.root}
      style={{ height: HEIGHT }}
      tabIndex={0}
      role="slider"
      aria-label="每秒流量，左右方向键选择时间"
      aria-valuemin={-Math.max(0, known - 1)}
      aria-valuemax={0}
      aria-valuenow={-(at ?? 0)}
      aria-valuetext={
        reading
          ? `${at} 秒前，下行 ${rate(reading.down)}，上行 ${rate(reading.up)}`
          : `最大 ${rate(Math.max(...upload, ...download, 0))}`
      }
      onPointerMove={onPointer}
      onPointerDown={onPointer}
      onPointerLeave={() => setAgo(null)}
      onBlur={() => setAgo(null)}
      onKeyDown={onKeyDown}
    >
      {width > 0 && (
        <svg width={width} height={HEIGHT} aria-hidden="true">
          {ticks.map((tick) => (
            <g key={tick}>
              <line className={css.grid} x1={LEFT} x2={width - RIGHT} y1={y(tick)} y2={y(tick)} />
              <text className={css.label} x={LEFT - 10} y={y(tick) + 4} textAnchor="end">
                {tick === 0 ? '0' : rate(tick)}
              </text>
            </g>
          ))}
          {[119, 60, 0].map((n) => (
            <text
              key={n}
              className={css.label}
              x={x(n)}
              y={HEIGHT - 6}
              textAnchor={n === 119 ? 'start' : n === 0 ? 'end' : 'middle'}
            >
              {n === 0 ? '现在' : n === 60 ? '1 分钟前' : '2 分钟前'}
            </text>
          ))}
          {known > 1 && (
            <>
              <path
                className={css.area}
                d={`${line(download)}L${x(0)},${base}L${x(known - 1).toFixed(1)},${base}Z`}
              />
              <path className={css.upload} d={line(upload)} />
              <path className={css.download} d={line(download)} />
            </>
          )}
          {reading && (
            <>
              <line className={css.cross} x1={x(at!)} x2={x(at!)} y1={TOP} y2={base} />
              <circle className={css.uploadDot} cx={x(at!)} cy={y(reading.up)} r={4} />
              <circle className={css.downloadDot} cx={x(at!)} cy={y(reading.down)} r={4} />
            </>
          )}
        </svg>
      )}
      {reading && (
        <div
          className={css.tip}
          // 靠右时放到线的左边，不出界
          style={x(at!) > width / 2 ? { right: width - x(at!) + 12 } : { left: x(at!) + 12 }}
        >
          <small>{at === 0 ? '刚才' : `${at} 秒前`}</small>
          <span>
            <i className={css.keyDownload} />
            <strong>{rate(reading.down)}</strong>下行
          </span>
          <span>
            <i className={css.keyUpload} />
            <strong>{rate(reading.up)}</strong>上行
          </span>
        </div>
      )}
    </div>
  )
}
