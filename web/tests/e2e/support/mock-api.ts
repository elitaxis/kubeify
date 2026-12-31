import type { Page, Route } from "@playwright/test"
import type { AccountView, ItemList, MailSettingsView, MyPermissions, Org, Server, SessionView, SetupStatusView, SignInOptions, VersionResponse } from "../../../src/lib/api/types"

// The whole API answered here, sign-in included, for what the real server can't be made to do on cue: answers that
// come late, a session that ends between two requests, another person signing in. Nothing reaches the backend.

const at = "2026-12-01T12:00:00Z"

export interface Person {
  id: string
  name: string
  // What this person's organization is called, to tell whose data is on screen.
  org: string
}

export const ada: Person = { id: "u1", name: "Ada", org: "Larchwood" }
export const bo: Person = { id: "u2", name: "Bo", org: "Harbor" }

export interface Reply {
  status?: number
  json?: unknown
}

type Handler = (request: { method: string; path: string; body: unknown }) => Reply | undefined | Promise<Reply | undefined>

export interface MockApi {
  // Who a session check finds; null is signed out.
  person: Person | null
  // Answers before the defaults do; undefined leaves a request to them. Replace it to change the server's mind.
  handler: Handler
  // Every request so far, like "POST /auth/login".
  calls: string[]
}

export const problem = (status: number, code: string, extra: Record<string, unknown> = {}): Reply => ({ status, json: { type: "about:blank", title: code, status, code, ...extra } })

export const server = (id: string, name: string): Server => ({
  id,
  name,
  hostname: name,
  status: "online",
  purpose: "apps",
  is_control_plane: false,
  labels: {},
  build: { effective_concurrency: 2, emulated_platforms: [], running: 0 },
  facts: null,
  agent_version: "1.6.0",
  arch: "x86_64",
  os_id: "debian",
  os_version: "13",
  enrolled_at: at,
  enrolled_from: "192.0.2.10",
  last_seen_at: at,
  removed_at: null,
  tailscale: { state: "not_installed", version: null, addresses: [], dns_name: null, message: null },
})

const user = (person: Person): AccountView["user"] => ({
  id: person.id,
  email: `${person.id}@example.com`,
  display_name: person.name,
  email_verified: true,
  instance_admin: true,
})

export const account = (person: Person): AccountView => ({
  user: user(person),
  has_password: true,
  identities: 0,
  created_at: at,
  two_factor: { enabled: false, required: false, totp: false, passkeys: 0, recovery_codes_remaining: 0 },
})

function defaults(person: Person | null, method: string, path: string): Reply {
  // Typed, so an answer the real API couldn't give doesn't compile.
  const answer = <T>(json: T): Reply => ({ json })
  if (path === "/auth/session") {
    return answer<SessionView>(
      person
        ? { authenticated: true, csrf_token: "t", session_id: "s", expires_at: at, two_factor_setup_required: false, user: user(person) }
        : { authenticated: false, two_factor_setup_required: false },
    )
  }
  if (path === "/setup") return answer<SetupStatusView>({ available: false, status: "completed" })
  if (path === "/auth/providers") return answer<SignInOptions>({ password: true, passkeys: false, providers: [], registration_mode: "disabled", setup_available: false })
  if (path === "/version") return answer<Partial<VersionResponse>>({ version: "1.6.0" })
  if (path.startsWith("/auth/")) return { json: { status: "signed_in" } }
  if (!person) return problem(401, "unauthenticated")
  if (path === "/orgs") return answer<ItemList<Org>>({ items: [{ id: `o-${person.id}`, name: person.org, slug: person.id, is_default: true, created_at: at, updated_at: at }] })
  if (path === "/me") return answer<AccountView>(account(person))
  if (path === "/me/permissions") {
    const permissions = ["project:create", "project:read", "resource:read", "settings:manage"]
    return answer<MyPermissions>({ user_id: person.id, instance_admin: true, permissions, held_anywhere: permissions, instance_permissions: ["instance:servers", "instance:settings"] })
  }
  if (["/servers", "/clusters", "/join-tokens"].includes(path)) return { json: [] }
  // One thing's own pages say what they need themselves.
  if (/^\/(servers|resources|projects)\/./.test(path)) return problem(404, "not_found")
  if (path === "/instance/mail" && method === "GET") return answer<MailSettingsView>({ configured: false, provider: null, from_address: null, from_name: null, smtp: null, resend_api_key_set: false })
  // Lists, by the names the API gives them.
  return { json: { items: [], channels: [], names: [] } }
}

export async function mockApi(page: Page, person: Person | null, handler: Handler = () => undefined): Promise<MockApi> {
  const api: MockApi = { person, handler, calls: [] }
  await page.route("**/api/v1/**", async (route: Route) => {
    const request = route.request()
    const method = request.method()
    const path = new URL(request.url()).pathname.replace("/api/v1", "")
    api.calls.push(`${method} ${path}`)
    // Decided when the request arrives, like a server would, however late the answer is.
    const fallback = defaults(api.person, method, path)
    const reply = (await api.handler({ method, path, body: request.postDataJSON() as unknown })) ?? fallback
    const status = reply.status ?? 200
    await route
      .fulfill({ status, contentType: status < 400 ? "application/json" : "application/problem+json", body: JSON.stringify(reply.json ?? null) })
      // The page left or cancelled the request meanwhile.
      .catch(() => undefined)
  })
  return api
}

// A reply held back until `release`.
export function held(): { wait: Promise<void>; release: () => void } {
  let release: () => void = () => undefined
  const wait = new Promise<void>((resolve) => (release = resolve))
  return { wait, release }
}
