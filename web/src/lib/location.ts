"use client"

import { useSyncExternalStore } from "react"

export interface LocationParams {
  query: URLSearchParams
  fragment: URLSearchParams
  // False during server rendering and hydration; screens show a placeholder until then.
  ready: boolean
}

const notReady: LocationParams = { query: new URLSearchParams(), fragment: new URLSearchParams(), ready: false }

// The snapshot outlives clearFragment(), so a token read from the fragment stays available after
// it's dropped from the address bar.
let captured: { href: string; value: LocationParams } | null = null

function snapshot(): LocationParams {
  const href = window.location.href
  if (captured?.href === href) return captured.value
  captured = {
    href,
    value: {
      query: new URLSearchParams(window.location.search),
      fragment: new URLSearchParams(window.location.hash.replace(/^#/, "")),
      ready: true,
    },
  }
  return captured.value
}

function subscribe(onChange: () => void) {
  window.addEventListener("popstate", onChange)
  window.addEventListener("hashchange", onChange)
  return () => {
    window.removeEventListener("popstate", onChange)
    window.removeEventListener("hashchange", onChange)
  }
}

export function useLocationParams(): LocationParams {
  return useSyncExternalStore(subscribe, snapshot, () => notReady)
}

// Tokens arrive in the fragment so they never reach server logs; drop them from the address bar once read.
export function clearFragment(): void {
  const { pathname, search, hash } = window.location
  if (!hash) return
  window.history.replaceState(window.history.state, "", `${pathname}${search}`)
  if (captured) captured = { href: window.location.href, value: captured.value }
}

const PENDING_INVITE = "kubeify-pending-invite"

export function storePendingInvite(token: string): void {
  try {
    sessionStorage.setItem(PENDING_INVITE, token)
  } catch {
    // Storage can be blocked; the person can open the invite link again.
  }
}

export function pendingInvite(): string | null {
  try {
    return sessionStorage.getItem(PENDING_INVITE)
  } catch {
    return null
  }
}

export function clearPendingInvite(): void {
  try {
    sessionStorage.removeItem(PENDING_INVITE)
  } catch {
    // nothing stored
  }
}
