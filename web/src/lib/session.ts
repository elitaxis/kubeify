import { queryOptions, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query"
import { redirect, useLocation, useNavigate, useRouter } from "@tanstack/react-router"
import { useCallback, useEffect, type ReactNode } from "react"
import { api, ApiError, onApiProblem, rememberCsrfToken } from "./api"
import type { SessionUser, SessionView, SetupStatusView } from "./api/types"
import { clearCache, hasFailedRead } from "./data"
import { linkTo, type AppLink } from "./links"
import { claimTab, forgetTab } from "./location"
import { DEFAULT_ROUTE, providerReturnTo, safeReturnTo } from "./return-to"

export type SessionState =
  | { status: "loading" }
  | { status: "signed-out" }
  | { status: "signed-in"; user: SessionUser; sessionId: string | null; expiresAt: string | null; twoFactorSetupRequired: boolean }

export { DEFAULT_ROUTE, providerReturnTo, safeReturnTo }
export const TWO_FACTOR_ROUTE = "/account/security"

export function loginLink(returnTo?: string): AppLink {
  return linkTo({ to: "/login", search: !returnTo || returnTo === DEFAULT_ROUTE || returnTo === "/" ? {} : { return_to: returnTo } })
}

function enrollLink(returnTo?: string): AppLink {
  return linkTo({ to: TWO_FACTOR_ROUTE, search: { required: "1", ...(returnTo ? { return_to: returnTo } : {}) } })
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

const readSession = (): Promise<SessionState> => api.get<SessionView>("/auth/session").then(toState, () => ({ status: "signed-out" }))

const sessionQuery = queryOptions({ queryKey: ["session"], queryFn: readSession })

// Whose pages this tab has shown since it loaded.
let owner: string | null = null

// Another person starts with a fresh page. What the last one left in this tab (answers still on their way, drafts, messages,
// the line of saves for a resource) goes with the old one, whoever keeps it. The caller never goes on.
function startOver(): Promise<never> {
  forgetTab()
  // The old page runs until the new one is there, and may store something once more.
  window.addEventListener("pagehide", forgetTab)
  window.location.reload()
  return new Promise(() => undefined)
}

let checks = 0
let latest: Promise<SessionState> = Promise.resolve({ status: "signed-out" })

// Asks the server again who is signed in. A check already on its way may answer from before a sign-in, so it doesn't
// count any more: whoever waits for it gets what the later one finds.
export function refreshSession(client: QueryClient): Promise<SessionState> {
  latest = check(client, ++checks)
  return latest
}

async function check(client: QueryClient, number: number): Promise<SessionState> {
  await client.cancelQueries({ queryKey: sessionQuery.queryKey })
  const now = await readSession()
  if (number !== checks) return latest
  const before = client.getQueryData(sessionQuery.queryKey)
  const known = before?.status === "signed-in" ? before.user.id : null
  if (known && now.status === "signed-in" && now.user.id !== known) return startOver()
  client.setQueryData(sessionQuery.queryKey, now)
  if (known && now.status !== "signed-in") clearCache()
  return now
}

interface Session {
  state: SessionState
  refresh: () => Promise<SessionState>
  signOut: (returnTo?: string) => Promise<void>
}

const LOADING: SessionState = { status: "loading" }

export function useSession(): Session {
  const client = useQueryClient()
  const navigate = useNavigate()
  const { data: state = LOADING } = useQuery(sessionQuery)
  const refresh = useCallback(() => refreshSession(client), [client])
  // `returnTo` brings the person back after signing in again (only in-app paths are kept).
  const signOut = useCallback(
    async (returnTo?: string) => {
      try {
        await api.post("/auth/logout")
      } finally {
        checks += 1
        latest = Promise.resolve({ status: "signed-out" })
        client.setQueryData(sessionQuery.queryKey, { status: "signed-out" })
        clearCache()
        void navigate({ ...loginLink(returnTo ? safeReturnTo(returnTo) : undefined), replace: true })
      }
    },
    [client, navigate],
  )
  return { state, refresh, signOut }
}

export function useSignedInUser(): SessionUser {
  const { state } = useSession()
  if (state.status !== "signed-in") throw new Error("useSignedInUser needs a signed-in session.")
  return state.user
}

// The address as it was typed or linked, so an app's sign-in request comes back exactly as it was sent.
function currentAddress(): string {
  return `${window.location.pathname}${window.location.search}`
}

interface GuardOptions {
  // The enrollment screen then offers the way back here, for a page opened from outside the app.
  returnAfterEnrolling?: boolean
}

const mustEnroll = (state: SessionState, pathname: string) => state.status === "signed-in" && state.twoFactorSetupRequired && pathname !== TWO_FACTOR_ROUTE

// `beforeLoad` of a route that needs a session. Signed-out people go to sign-in (or setup on a fresh install), and
// an instance that requires 2FA keeps people on the enrollment screen until they add one. This only decides what
// is shown: the API checks every request itself.
export function requireSession({ returnAfterEnrolling = false }: GuardOptions = {}) {
  return ({ context, location, cause, preload }: { context: { queryClient: QueryClient }; location: { pathname: string }; cause: "enter" | "stay" | "preload"; preload: boolean }): void | Promise<void> => {
    if (preload) return
    const known = context.queryClient.getQueryData(sessionQuery.queryKey)
    // Moving around inside the app: what is known holds until a request says otherwise.
    if (cause === "stay" && known?.status === "signed-in" && !mustEnroll(known, location.pathname)) return
    return admit(context.queryClient, cause === "stay" ? known : undefined, location.pathname, returnAfterEnrolling)
  }
}

async function admit(client: QueryClient, known: SessionState | undefined, pathname: string, returnAfterEnrolling: boolean): Promise<void> {
  const address = currentAddress()
  const state = known ?? (await refreshSession(client))
  if (state.status !== "signed-in") {
    const setup = await api.get<SetupStatusView>("/setup").catch(() => null)
    throw redirect({ ...(setup?.available ? linkTo({ to: "/setup" }) : loginLink(address)), replace: true })
  }
  if (owner !== null && owner !== state.user.id) return startOver()
  owner = state.user.id
  claimTab(owner)
  if (mustEnroll(state, pathname)) throw redirect({ ...enrollLink(returnAfterEnrolling ? address : undefined), replace: true })
}

// Around the pages behind `requireSession`: shows `fallback` while nobody is signed in, and follows what the API
// says while the page is open. A session that ended (401) or a new 2FA requirement goes through the guard again.
export function RequireSession({ children, fallback, returnAfterEnrolling = false }: GuardOptions & { children: ReactNode; fallback: ReactNode }) {
  const { state, refresh } = useSession()
  const client = useQueryClient()
  const router = useRouter()
  const navigate = useNavigate()
  const pathname = useLocation({ select: (location) => location.pathname })

  // The page's first requests start with its code, before anything here listens.
  useEffect(() => {
    if (hasFailedRead(client, (error) => error instanceof ApiError && (error.status === 401 || error.reason === "two_factor_setup_required"))) void refresh()
  }, [client, refresh])

  useEffect(() => {
    return onApiProblem((error, path) => {
      if (path.startsWith("/auth/")) return
      if (error.status === 401) {
        void refresh()
      } else if (error.reason === "two_factor_setup_required" && pathname !== TWO_FACTOR_ROUTE) {
        // Already enrolling: going there again would drop the way back from the address.
        void navigate(enrollLink(returnAfterEnrolling ? currentAddress() : undefined))
      }
    })
  }, [refresh, navigate, returnAfterEnrolling, pathname])

  const allowed = state.status === "signed-in" && !mustEnroll(state, pathname)
  useEffect(() => {
    if (state.status !== "loading" && !allowed) void router.invalidate()
  }, [state.status, allowed, router])

  return allowed ? children : fallback
}
