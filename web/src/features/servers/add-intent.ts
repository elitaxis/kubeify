"use client"

import { useEffect } from "react"
import type { ServerPurpose } from "./model"

export interface AddServerOptions {
  // "builds" when the person came to add a build server (a deploy that nothing could build).
  purpose?: ServerPurpose
}

// The palette's "Add server" (and a failed deploy's "Add a build server") opens the dialog on the servers page,
// whether it's already open or not.
let pending: AddServerOptions | null = null
const listeners = new Set<() => void>()

export function requestAddServer(options: AddServerOptions = {}): void {
  pending = options
  for (const listener of listeners) listener()
}

export function useAddServerIntent(open: (options: AddServerOptions) => void, enabled: boolean): void {
  useEffect(() => {
    if (!enabled) return
    const take = () => {
      if (!pending) return
      const options = pending
      pending = null
      open(options)
    }
    take()
    listeners.add(take)
    return () => {
      listeners.delete(take)
    }
  }, [open, enabled])
}
