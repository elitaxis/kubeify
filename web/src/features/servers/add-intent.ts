"use client"

import type { Route } from "next"
import { useEffect } from "react"
import type { ServerPurpose } from "./model"

export interface AddServerOptions {
  // "builds" when the person came to add a build server (a deploy that nothing could build).
  purpose?: ServerPurpose
}

// A link that opens Add server on the servers page: `?add=1`, or `?add=builds` with "Dedicated build server"
// chosen. The page opens the dialog and drops the parameter (replace), so Back returns to where the link was
// and a reload doesn't reopen it.
export function addServerHref(purpose?: ServerPurpose): Route {
  return `/servers?add=${purpose === "builds" ? "builds" : "1"}` as Route
}

export function addServerPurpose(param: string | null): ServerPurpose | null {
  if (!param) return null
  return param === "builds" ? "builds" : "apps"
}

// The palette's "Add server" opens the dialog on the servers page, whether it's already open or not.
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
