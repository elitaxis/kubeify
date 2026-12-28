import { useCallback, useSyncExternalStore } from "react"

const clocks = new Map<number, { now: number; listeners: Set<() => void>; timer?: number }>()

function clockFor(intervalMs: number) {
  let clock = clocks.get(intervalMs)
  if (!clock) {
    clock = { now: Date.now(), listeners: new Set() }
    clocks.set(intervalMs, clock)
  }
  return clock
}

// The current time, refreshed every `intervalMs`, for relative times that should age on screen.
// 0 while server rendering and hydrating, so server and client markup agree; callers can wait for it.
export function useNow(intervalMs = 1000): number {
  const subscribe = useCallback(
    (listener: () => void) => {
      const clock = clockFor(intervalMs)
      clock.listeners.add(listener)
      if (clock.timer === undefined) {
        clock.now = Date.now()
        clock.timer = window.setInterval(() => {
          clock.now = Date.now()
          for (const notify of clock.listeners) notify()
        }, intervalMs)
      }
      return () => {
        clock.listeners.delete(listener)
        if (clock.listeners.size === 0) {
          window.clearInterval(clock.timer)
          clock.timer = undefined
        }
      }
    },
    [intervalMs],
  )
  return useSyncExternalStore(
    subscribe,
    () => clockFor(intervalMs).now,
    () => 0,
  )
}
