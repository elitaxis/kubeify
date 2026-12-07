"use client"

import type { Route } from "next"
import { useRouter } from "next/navigation"
import { useCallback, useEffect, useRef, type MouseEvent } from "react"

type Router = ReturnType<typeof useRouter>

// Whether an in-app navigation replaces the current history entry instead of adding one. The project canvas
// sets it while a resource panel is open: everything that only moves within that panel (another tab, a deploy,
// Overview's "All deployments", the palette's "api settings") replaces, so the panel stays one history entry.
let replaceWhen: ((href: string) => boolean) | null = null

export function useReplaceWhen(test: ((href: string) => boolean) | null): void {
  const latest = useRef(test)
  useEffect(() => {
    latest.current = test
  })
  const active = test !== null
  useEffect(() => {
    if (!active) return
    const policy = (href: string) => latest.current?.(href) ?? false
    replaceWhen = policy
    return () => {
      if (replaceWhen === policy) replaceWhen = null
    }
  }, [active])
}

export function shouldReplace(href: string): boolean {
  return replaceWhen?.(href) ?? false
}

// router.push, or router.replace when the current policy says the destination stays where you are.
export function navigate(router: Router, href: Route, options?: { scroll?: boolean }): void {
  if (shouldReplace(href)) router.replace(href, { scroll: false, ...options })
  else router.push(href, options)
}

export function useNavigate(): (href: Route) => void {
  const router = useRouter()
  return useCallback((href: Route) => navigate(router, href), [router])
}

// For a container of links (the canvas panel): a plain click on a link the policy covers replaces instead of
// pushing. Modified clicks, new-tab links and downloads keep their usual behavior.
export function useReplacingLinks(): (event: MouseEvent<HTMLElement>) => void {
  const router = useRouter()
  return useCallback(
    (event: MouseEvent<HTMLElement>) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      const anchor = (event.target as HTMLElement).closest<HTMLAnchorElement>("a[href]")
      if (!anchor || (anchor.target && anchor.target !== "_self") || anchor.hasAttribute("download")) return
      const url = new URL(anchor.href, window.location.href)
      if (url.origin !== window.location.origin) return
      const href = `${url.pathname}${url.search}${url.hash}` as Route
      if (!shouldReplace(href)) return
      event.preventDefault()
      event.stopPropagation()
      router.replace(href, { scroll: false })
    },
    [router],
  )
}
