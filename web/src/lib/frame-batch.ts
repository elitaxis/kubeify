"use client"

import { useCallback, useEffect, useRef } from "react"

// The most log lines a viewer keeps; older ones are dropped from the front (Download keeps what's shown).
export const MAX_LOG_LINES = 10_000

// Collects items pushed between frames and hands them to `flush` once per animation frame, so a busy stream
// re-renders (and copies its line array) at most once a frame instead of once per message. In a hidden tab
// frames don't run: past `limit` pending items it flushes right away, so the buffer stays bounded.
export function useFrameBatch<T>(flush: (items: T[]) => void, limit = MAX_LOG_LINES): (items: readonly T[]) => void {
  const pending = useRef<T[]>([])
  const frame = useRef<number | undefined>(undefined)
  const target = useRef(flush)
  useEffect(() => {
    target.current = flush
  })
  useEffect(
    () => () => {
      if (frame.current !== undefined) cancelAnimationFrame(frame.current)
      frame.current = undefined
      pending.current = []
    },
    [],
  )
  return useCallback(
    (items: readonly T[]) => {
      if (!items.length) return
      for (const item of items) pending.current.push(item)
      const drain = () => {
        frame.current = undefined
        const batch = pending.current
        pending.current = []
        if (batch.length) target.current(batch)
      }
      if (pending.current.length >= limit) {
        if (frame.current !== undefined) cancelAnimationFrame(frame.current)
        drain()
        return
      }
      if (frame.current === undefined) frame.current = requestAnimationFrame(drain)
    },
    [limit],
  )
}
