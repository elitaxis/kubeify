// Pure helpers for the page where a person lets an app (an AI assistant) use Kubeify as them: what the app asked
// for, what each choice grants and which addresses the browser may be sent to. No React and no `@/` runtime imports,
// so the unit tests run this file directly.
import type { MyPermissions, OauthRequest, OauthRequestView, PermissionCatalog, PermissionInfo } from "@/lib/api/types"

export const CONSENT_PATH = "/oauth/authorize"

// The app's request from the address; null when the link is missing what every request has. Everything else is for
// the server to check: it answers with what's wrong in words.
export function oauthRequest(query: { get: (name: string) => string | null }): OauthRequest | null {
  const clientId = query.get("client_id")
  const redirectUri = query.get("redirect_uri")
  if (!clientId || !redirectUri) return null
  const request: OauthRequest = {
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: query.get("response_type") ?? "",
    code_challenge: query.get("code_challenge") ?? "",
    code_challenge_method: query.get("code_challenge_method") ?? "",
  }
  for (const name of ["scope", "state", "resource"] as const) {
    const value = query.get(name)
    if (value !== null) request[name] = value
  }
  return request
}

export type Access = "view" | "all" | "choose"

// Permissions that end in ":read" but can show secrets: files in storage hold whatever an app keeps there, and the
// audit log opens recorded terminal sessions. "View only" leaves them out, so it matches the built-in Viewer role.
const READS_SECRETS = new Set(["volume:read", "audit:read"])

// Never ticked because an app asked: anyone can write a link that asks for them, so the person has to pick them.
const SHOWS_SECRETS = new Set([...READS_SECRETS, "env:read_secret", "terminal:open"])

export interface Offer {
  // Organization permissions the person holds somewhere and may pass on.
  permissions: PermissionInfo[]
  // Permissions for all of Kubeify, for Kubeify admins only.
  instance: PermissionInfo[]
}

// What the person may give away: never more than they hold, and never what only owners can have.
export function offerFor(
  catalog: Pick<PermissionCatalog, "permissions" | "instance_permissions">,
  mine: Pick<MyPermissions, "held_anywhere" | "instance_permissions">,
  instanceAdmin: boolean,
): Offer {
  const held = new Set(mine.held_anywhere)
  const heldInstance = new Set(instanceAdmin ? mine.instance_permissions : [])
  return {
    permissions: catalog.permissions.filter((item) => !item.owner_only && held.has(item.name)),
    instance: catalog.instance_permissions
      .filter((item) => heldInstance.has(item.name))
      .map((item) => ({ name: item.name, description: item.description, level: "org" as const, owner_only: false })),
  }
}

export function viewOnly(offer: Offer): string[] {
  return offer.permissions.map((item) => item.name).filter((name) => name.endsWith(":read") && !READS_SECRETS.has(name))
}

export interface Start {
  access: Access
  // What "Choose permissions" starts with.
  selected: Set<string>
  // How many of the permissions the app asked for the person can give.
  offered: number
  // The app asked for some that show secrets or cover all of Kubeify; they start unticked.
  heldBack: PermissionInfo[]
  // Ticked although the app didn't ask: without them it can't find what the others are for.
  added: PermissionInfo[]
}

// Without it the API answers as if no project existed, whatever else an app may do there.
const SEES_PROJECTS = "project:read"
const SEES_RESOURCES = "resource:read"

// The permission to see projects, when the chosen ones are of no use without it and the person could give it.
export function missingProjects(offer: Offer, selected: ReadonlySet<string>): PermissionInfo | undefined {
  if (selected.has(SEES_PROJECTS) || !offer.permissions.some((item) => item.level !== "org" && selected.has(item.name))) return undefined
  return offer.permissions.find((item) => item.name === SEES_PROJECTS)
}

// An app that asked for permissions starts at "Choose permissions" with those the person can give, except the ones
// that show secrets or cover all of Kubeify, and with those it needs to find anything; any other starts at
// "View only" (and "Choose permissions" then starts from the same set), if there is anything to view.
export function startingAccess(offer: Offer, asked: Pick<OauthRequestView, "requested_permissions" | "requested_instance_permissions">): Start {
  const wanted = new Set(asked.requested_permissions)
  const wantedInstance = new Set(asked.requested_instance_permissions)
  const asks = offer.permissions.filter((item) => wanted.has(item.name))
  const heldBack = [...asks.filter((item) => SHOWS_SECRETS.has(item.name)), ...offer.instance.filter((item) => wantedInstance.has(item.name))]
  const selected = asks.map((item) => item.name).filter((name) => !SHOWS_SECRETS.has(name))
  const offered = selected.length + heldBack.length
  const needed = new Set<string>()
  if (asks.some((item) => item.level !== "org")) needed.add(SEES_PROJECTS)
  if (asks.some((item) => item.level === "resource")) needed.add(SEES_RESOURCES)
  const added = offer.permissions.filter((item) => needed.has(item.name) && !wanted.has(item.name))
  if (offered > 0) return { access: "choose", selected: new Set([...selected, ...added.map((item) => item.name)]), offered, heldBack, added }
  const reads = viewOnly(offer)
  return { access: reads.length > 0 ? "view" : "choose", selected: new Set(reads), offered, heldBack: [], added: [] }
}

// What allowing gives the app, as the API takes it. "View only" never carries permissions for all of Kubeify.
export function granted(offer: Offer, access: Access, selected: ReadonlySet<string>, instance: ReadonlySet<string>): { permissions: string[]; instance_permissions: string[] } {
  const names = offer.permissions.map((item) => item.name)
  const permissions = access === "view" ? viewOnly(offer) : access === "all" ? names : names.filter((name) => selected.has(name))
  const instancePermissions = access === "view" ? [] : offer.instance.map((item) => item.name).filter((name) => instance.has(name))
  return { permissions: permissions.sort(), instance_permissions: instancePermissions.sort() }
}

// The app runs on this computer: it listens on a local address, or the browser opens it through its own kind of
// link ("cursor:"), which the server shows with its colon.
export function isLocalApp(view: Pick<OauthRequestView, "redirect_host" | "redirect_loopback">): boolean {
  return view.redirect_loopback || view.redirect_host.endsWith(":")
}

// Addresses that would run code in this page or open local content instead of going back to an app.
const REFUSED_SCHEMES = new Set(["javascript:", "data:", "vbscript:", "blob:", "file:"])

// The server only answers with an address it checked; this is the last look before the browser goes there. The
// parsed scheme decides, since browsers ignore case, leading spaces and tabs or newlines inside it.
export function safeRedirect(url: string): boolean {
  try {
    return !REFUSED_SCHEMES.has(new URL(url).protocol)
  } catch {
    return false
  }
}
