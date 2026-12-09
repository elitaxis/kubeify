"use client"

import { usePathname } from "next/navigation"
import { useMemo } from "react"

type ParamNames<Route extends string> = Route extends `${string}[${infer Name}]${infer Rest}` ? Name | ParamNames<Rest> : never

// The ids of a route with ids in its path, read from the address: the static export builds such a route for
// one placeholder id (see static-params), so Next.js' own `params` hold the placeholder, not the id.
export function useRouteParams<Route extends string>(route: Route): Record<ParamNames<Route>, string> {
  const pathname = usePathname()
  return useMemo(() => {
    const want = route.split("/").filter(Boolean)
    const have = pathname.split("/").filter(Boolean)
    const out: Record<string, string> = {}
    want.forEach((segment, index) => {
      const name = /^\[(\w+)\]$/.exec(segment)?.[1]
      if (!name) return
      const raw = have[index] ?? ""
      try {
        out[name] = decodeURIComponent(raw)
      } catch {
        out[name] = raw
      }
    })
    return out as Record<ParamNames<Route>, string>
  }, [route, pathname])
}
