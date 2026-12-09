"use client"

import { useEffect, useState } from "react"
import { apiFetch } from "@/lib/api"
import type { FreezeStatus, FreezeWindowList } from "@/lib/api/types"

// The freeze in force per environment, refreshed every minute for the environment band.
export function useFreezeStatus(environmentIds: readonly string[]): Record<string, FreezeStatus> {
  const [byEnv, setByEnv] = useState<Record<string, FreezeStatus>>({})
  const ids = environmentIds.join(",")
  useEffect(() => {
    if (!ids) return
    let cancelled = false
    const load = async () => {
      const entries = await Promise.all(
        ids.split(",").map(async (id) => {
          try {
            return [id, (await apiFetch<FreezeWindowList>(`/environments/${id}/freeze-windows`)).frozen ?? null] as const
          } catch {
            return [id, null] as const
          }
        }),
      )
      if (cancelled) return
      const next = Object.fromEntries(entries.filter((entry): entry is readonly [string, FreezeStatus] => entry[1] !== null))
      // Unchanged (the usual minute): keep the same object, so the canvas doesn't re-render for nothing.
      setByEnv((current) => (JSON.stringify(current) === JSON.stringify(next) ? current : next))
    }
    const first = window.setTimeout(load, 0)
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void load()
    }, 60_000)
    return () => {
      cancelled = true
      window.clearTimeout(first)
      window.clearInterval(timer)
    }
  }, [ids])
  return byEnv
}
