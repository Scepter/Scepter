import { useEffect, useRef } from 'react'

/**
 * 打开的详情变了以后，如果焦点原来在的东西看不见了，就把它放到 `find` 给的地方。
 * `opened` 是现在打开的（null 是在看列表），`last` 是上一次打开的：回到列表时焦点回到那一行。
 * 宽屏两栏都在，焦点没丢，什么都不做。
 */
export function useFocusRescue(
  opened: string | null,
  find: (opened: string | null, last: string | null) => HTMLElement | null | undefined,
): void {
  /** undefined 是刚打开页面：焦点本来就不在哪，不动它。 */
  const last = useRef<string | null | undefined>(undefined)
  useEffect(() => {
    const { activeElement } = document
    const lost =
      !activeElement ||
      activeElement === document.body ||
      !activeElement.checkVisibility({ visibilityProperty: true })
    if (lost && last.current !== undefined) {
      find(opened, last.current)?.focus({ preventScroll: true })
    }
    last.current = opened
    // `find` 每次都是新的，只看打开的变了没有
    // oxlint-disable-next-line react/exhaustive-deps
  }, [opened])
}
