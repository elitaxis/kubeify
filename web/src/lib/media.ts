"use client"

import { useSyncExternalStore } from "react"

// The shell's phone breakpoint, the same one the CSS uses (56.25rem, 900px).
export const PHONE_QUERY = "(max-width: 56.25rem)"

function subscribe(query: string) {
  return (onChange: () => void) => {
    const list = window.matchMedia(query)
    list.addEventListener("change", onChange)
    return () => list.removeEventListener("change", onChange)
  }
}

const subscribers = new Map<string, (onChange: () => void) => () => void>()

export function useMediaQuery(query: string): boolean {
  let sub = subscribers.get(query)
  if (!sub) {
    sub = subscribe(query)
    subscribers.set(query, sub)
  }
  return useSyncExternalStore(
    sub,
    () => window.matchMedia(query).matches,
    () => false,
  )
}

export function useIsPhone(): boolean {
  return useMediaQuery(PHONE_QUERY)
}

export function isPhone(): boolean {
  return typeof window !== "undefined" && window.matchMedia(PHONE_QUERY).matches
}
