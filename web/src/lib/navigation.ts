import { useNavigate, useRouter, type RegisteredRouter } from "@tanstack/react-router"
import { useCallback, useEffect, useRef, type MouseEvent } from "react"
import { linkFromAddress, type AppLink } from "./links"

// Whether an in-app navigation replaces the current history entry instead of adding one. The project canvas
// sets it while a resource panel is open: what stays on the open tab (another deploy) replaces, and another tab adds
// an entry, like the tabs of the resource's own page, so Back returns to the tab you came from.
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

function shouldReplace(href: string): boolean {
  return replaceWhen?.(href) ?? false
}

// Goes to `link`, replacing the current history entry (and keeping the scroll position) when the policy above says
// the destination stays where you are.
export function useGo(): (link: AppLink, options?: { resetScroll?: boolean }) => void {
  const router: Pick<RegisteredRouter, "buildLocation"> = useRouter()
  const navigate = useNavigate()
  return useCallback(
    (link, options) => {
      const stays = shouldReplace(router.buildLocation(link).href)
      void navigate({ ...link, ...(stays ? { replace: true, resetScroll: false } : {}), ...options })
    },
    [router, navigate],
  )
}

// For a container of links (the canvas panel): a plain click on a link the policy covers replaces instead of
// pushing. Modified clicks, new-tab links and downloads keep their usual behavior.
export function useReplacingLinks(): (event: MouseEvent<HTMLElement>) => void {
  const navigate = useNavigate()
  return useCallback(
    (event: MouseEvent<HTMLElement>) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      const anchor = (event.target as HTMLElement).closest<HTMLAnchorElement>("a[href]")
      if (!anchor || (anchor.target && anchor.target !== "_self") || anchor.hasAttribute("download")) return
      const url = new URL(anchor.href, window.location.href)
      if (url.origin !== window.location.origin) return
      const href = `${url.pathname}${url.search}${url.hash}`
      if (!shouldReplace(href)) return
      event.preventDefault()
      event.stopPropagation()
      void navigate({ ...linkFromAddress(href), replace: true, resetScroll: false })
    },
    [navigate],
  )
}
