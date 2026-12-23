import {
  useCallback,
  useEffect,
  useImperativeHandle,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
  type Ref,
} from 'react'
import { cx } from '../lib/cx'
import css from './VirtualList.module.css'

export interface VirtualListHandle {
  scrollToEnd: () => void
}

interface Props<T> {
  items: T[]
  /** 每一行一样高。 */
  rowHeight: number
  itemKey: (item: T) => string
  render: (item: T) => ReactNode
  label: string
  className?: string
  ref?: Ref<VirtualListHandle>
  /** 真正露在外面的行（不含上下多画的）变了。卸载时给空的。 */
  onVisible?: (items: T[]) => void
  /** 停在最底下时，新来的行让它继续停在最底下。一开始就在最底下。 */
  stickToEnd?: boolean
  onAtEndChange?: (atEnd: boolean) => void
}

const OVERSCAN = 6

/** 眼前从上往下的几行，和那时的位置。 */
interface Anchor {
  scrollTop: number
  first: number
  keys: string[]
}

/** 只画看得见的行。几千行的表滚动、每秒刷新都只碰几十个节点。 */
export function VirtualList<T>({
  items,
  rowHeight,
  itemKey,
  render,
  label,
  className,
  ref,
  onVisible,
  stickToEnd = false,
  onAtEndChange,
}: Props<T>) {
  const root = useRef<HTMLDivElement>(null)
  const [top, setTop] = useState(0)
  const [height, setHeight] = useState(0)
  const anchor = useRef<Anchor | null>(null)
  /** null 是还没量过。 */
  const atEnd = useRef<boolean | null>(null)

  useLayoutEffect(() => {
    const element = root.current!
    const observer = new ResizeObserver(() => setHeight(element.clientHeight))
    observer.observe(element)
    setHeight(element.clientHeight)
    return () => observer.disconnect()
  }, [])

  /** 滚动位置变了（用户滚的、我们改的）之后，把跟着它的都对上。 */
  const sync = useCallback(() => {
    const element = root.current!
    const { scrollTop, scrollHeight, clientHeight } = element
    setTop(scrollTop)
    const first = Math.floor(scrollTop / rowHeight)
    const count = Math.ceil(clientHeight / rowHeight)
    // 停在最上面时不锚：新来的行要看得到
    anchor.current =
      scrollTop > 0
        ? { scrollTop, first, keys: items.slice(first, first + count).map(itemKey) }
        : null
    // 半行以内都算在底下：缩放时的小数会差一点
    const now = scrollHeight - scrollTop - clientHeight < rowHeight / 2
    if (now !== atEnd.current) {
      atEnd.current = now
      onAtEndChange?.(now)
    }
  }, [items, itemKey, rowHeight, onAtEndChange])

  const scrollToEnd = useCallback(() => {
    const element = root.current!
    element.scrollTop = element.scrollHeight
    // 不等 scroll 事件：它来之前要是有新行，会按旧的位置拉回去
    sync()
  }, [sync])
  useImperativeHandle(ref, () => ({ scrollToEnd }), [scrollToEnd])

  // 行变了：粘底的滚到底；看着中间的，前面加了、去了行时滚动位置跟着走，眼前的内容不动
  useLayoutEffect(() => {
    const element = root.current!
    if (stickToEnd && atEnd.current !== false) element.scrollTop = element.scrollHeight
    else if (anchor.current) {
      const { scrollTop, first, keys } = anchor.current
      const found = locate(items, itemKey, keys)
      if (found) element.scrollTop = scrollTop + (found.index - first - found.nth) * rowHeight
    }
    sync()
  }, [items, itemKey, height, rowHeight, stickToEnd, sync])

  // 行变少了，浏览器还没把滚动位置拉回来
  const offset = Math.min(top, Math.max(0, items.length * rowHeight - height))
  const first = Math.floor(offset / rowHeight)
  const last = height === 0 ? first : Math.min(items.length, Math.ceil((offset + height) / rowHeight))
  const from = Math.max(0, first - OVERSCAN)
  const to = Math.min(items.length, last + OVERSCAN)

  useEffect(() => {
    onVisible?.(items.slice(first, last))
  }, [onVisible, items, first, last])
  useEffect(() => () => onVisible?.([]), [onVisible])

  return (
    <div ref={root} className={cx(css.root, className)} onScroll={sync} tabIndex={-1}>
      <ul className={css.track} aria-label={label} style={{ height: items.length * rowHeight }}>
        {items.slice(from, to).map((item, index) => (
          <li
            key={itemKey(item)}
            className={css.row}
            style={{ height: rowHeight, transform: `translateY(${(from + index) * rowHeight}px)` }}
            aria-setsize={items.length}
            aria-posinset={from + index + 1}
          >
            {render(item)}
          </li>
        ))}
      </ul>
    </div>
  )
}

/** 眼前的几行里还在的第一行，现在排在哪。最上面那行可能正好关了、被挤掉了。 */
function locate<T>(
  items: T[],
  itemKey: (item: T) => string,
  keys: string[],
): { nth: number; index: number } | null {
  const nth = new Map(keys.map((key, n) => [key, n]))
  let best: { nth: number; index: number } | null = null
  for (let index = 0; index < items.length; index += 1) {
    const n = nth.get(itemKey(items[index]))
    if (n !== undefined && (best === null || n < best.nth)) best = { nth: n, index }
    if (best?.nth === 0) break
  }
  return best
}
