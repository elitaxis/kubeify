"use client"

import type { Route } from "next"
import { usePathname, useRouter } from "next/navigation"
import { createContext, use, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { api, onApiProblem, rememberCsrfToken } from "./api"
import type { SessionUser, SessionView, SetupStatusView } from "./api/types"
import { clearCache } from "./data"
import { DEFAULT_ROUTE, providerReturnTo, safeReturnTo } from "./return-to"

export type SessionState =
  | { status: "loading" }
  | { status: "signed-out" }
  | { status: "signed-in"; user: SessionUser; sessionId: string | null; expiresAt: string | null; twoFactorSetupRequired: boolean }

interface SessionContextValue {
  state: SessionState
  refresh: () => Promise<SessionState>
  signOut: (returnTo?: string) => Promise<void>
}

const SessionContext = createContext<SessionContextValue | null>(null)

export { DEFAULT_ROUTE, providerReturnTo, safeReturnTo }
export const TWO_FACTOR_ROUTE = "/account/security" as Route

export function loginRoute(returnTo?: string): Route {
  if (!returnTo || returnTo === DEFAULT_ROUTE || returnTo === "/") return "/login" as Route
  return `/login?return_to=${encodeURIComponent(returnTo)}` as Route
}

function enrollRoute(returnTo?: string): Route {
  return `${TWO_FACTOR_ROUTE}?required=1${returnTo ? `&return_to=${encodeURIComponent(returnTo)}` : ""}` as Route
}

function toState(view: SessionView): SessionState {
  if (!view.authenticated || !view.user) return { status: "signed-out" }
  rememberCsrfToken(view.csrf_token)
  return {
    status: "signed-in",
    user: view.user,
    sessionId: view.session_id ?? null,
    expiresAt: view.expires_at ?? null,
    twoFactorSetupRequired: view.two_factor_setup_required,
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<SessionState>({ status: "loading" })
  const router = useRouter()

  const refresh = useCallback(
    () =>
      api.get<SessionView>("/auth/session").then(toState, (): SessionState => ({ status: "signed-out" })).then((next) => {
        setState(next)
        return next
      }),
    [],
  )

  useEffect(() => {
    let live = true
    api
      .get<SessionView>("/auth/session")
      .then(toState, (): SessionState => ({ status: "signed-out" }))
      .then((next) => {
        if (live) setState(next)
      })
    return () => {
      live = false
    }
  }, [])

  // `returnTo` brings the person back after signing in again (only in-app paths are kept).
  const signOut = useCallback(
    async (returnTo?: string) => {
      try {
        await api.post("/auth/logout")
      } finally {
        clearCache()
        setState({ status: "signed-out" })
        router.replace(returnTo ? loginRoute(safeReturnTo(returnTo)) : ("/login" as Route))
      }
    },
    [router],
  )

  const value = useMemo(() => ({ state, refresh, signOut }), [state, refresh, signOut])
  return <SessionContext value={value}>{children}</SessionContext>
}

export function useSession(): SessionContextValue {
  const value = use(SessionContext)
  if (!value) throw new Error("useSession needs a SessionProvider above it.")
  return value
}

export function useSignedInUser(): SessionUser {
  const { state } = useSession()
  if (state.status !== "signed-in") throw new Error("useSignedInUser needs a signed-in session.")
  return state.user
}

function currentLocation(): string {
  return `${window.location.pathname}${window.location.search}`
}

// Inside the app: signed-out people go to sign-in (or setup on a fresh install), and an
// instance that requires 2FA keeps people on the enrollment screen until they add one. With
// `returnAfterEnrolling` that screen then offers the way back here, for a page opened from outside the app.
export function RequireSession({ children, fallback, returnAfterEnrolling = false }: { children: ReactNode; fallback: ReactNode; returnAfterEnrolling?: boolean }) {
  const { state, refresh } = useSession()
  const router = useRouter()
  const pathname = usePathname()
  const redirecting = useRef(false)

  useEffect(() => {
    if (state.status !== "signed-out" || redirecting.current) return
    redirecting.current = true
    const returnTo = currentLocation()
    api
      .get<SetupStatusView>("/setup")
      .then((setup) => (setup.available ? ("/setup" as Route) : loginRoute(returnTo)))
      .catch(() => loginRoute(returnTo))
      .then((target) => router.replace(target))
  }, [state.status, router])

  useEffect(() => {
    return onApiProblem((error, path) => {
      if (path.startsWith("/auth/")) return
      if (error.status === 401) {
        void refresh()
      } else if (error.reason === "two_factor_setup_required" && pathname !== TWO_FACTOR_ROUTE) {
        // Already enrolling: going there again would drop the way back from the address.
        router.push(enrollRoute(returnAfterEnrolling ? currentLocation() : undefined))
      }
    })
  }, [refresh, router, returnAfterEnrolling, pathname])

  const mustEnroll = state.status === "signed-in" && state.twoFactorSetupRequired && pathname !== TWO_FACTOR_ROUTE
  useEffect(() => {
    if (mustEnroll) router.replace(enrollRoute(returnAfterEnrolling ? currentLocation() : undefined))
  }, [mustEnroll, router, returnAfterEnrolling])

  if (state.status !== "signed-in" || mustEnroll) return fallback
  return children
}
