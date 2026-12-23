import { useEffect } from 'react'
import { Store, useStore } from '../session/store'

const now = new Store(Date.now())
let users = 0
let timer: ReturnType<typeof setInterval> | undefined

/** 每秒走一次的墙钟，所有用它的共用一个定时器。 */
export function useNow(): number {
  useEffect(() => {
    users += 1
    if (users === 1) {
      now.set(Date.now())
      timer = setInterval(() => now.set(Date.now()), 1000)
    }
    return () => {
      users -= 1
      if (users === 0) clearInterval(timer)
    }
  }, [])
  return useStore(now)
}
