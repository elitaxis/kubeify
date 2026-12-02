"use client"

import { useEffect } from "react"

// The palette's "Add server" opens the dialog on the servers page, whether it's already open or not.
let pending = false
const listeners = new Set<() => void>()

export function requestAddServer(): void {
  pending = true
  for (const listener of listeners) listener()
}

export function useAddServerIntent(open: () => void, enabled: boolean): void {
  useEffect(() => {
    if (!enabled) return
    const take = () => {
      if (!pending) return
      pending = false
      open()
    }
    take()
    listeners.add(take)
    return () => {
      listeners.delete(take)
    }
  }, [open, enabled])
}
