import { useSyncExternalStore } from 'react'

/** 最小的可订阅状态。`value` 换成新对象才算变了，不在原地改。 */
export class Store<T> {
  private current: T
  private readonly listeners = new Set<() => void>()

  constructor(initial: T) {
    this.current = initial
  }

  get value(): T {
    return this.current
  }

  set(next: T): void {
    if (Object.is(next, this.current)) return
    this.current = next
    for (const listener of this.listeners) listener()
  }

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }
}

export function useStore<T>(store: Store<T>): T
/** `select` 要返回状态里已有的值或者原始值，不能每次新建对象。 */
export function useStore<T, U>(store: Store<T>, select: (value: T) => U): U
export function useStore<T, U>(store: Store<T>, select?: (value: T) => U): T | U {
  return useSyncExternalStore(store.subscribe, () =>
    select ? select(store.value) : store.value,
  )
}
