// Pure helpers for named middlewares (decision n61) and a domain's backend options (n62): the drafts the forms edit,
// the request bodies they send, and the one-line summaries lists show. No React and no `@/` runtime imports, so the
// unit tests run this file directly (`pnpm test:unit`).
import type { MiddlewareConfig, MiddlewareKind } from "@/lib/api/types"

export const KINDS: readonly { value: MiddlewareKind; label: string; hint: string }[] = [
  { value: "forward_auth", label: "Sign-in service", hint: "Asks a sign-in service (TinyAuth, Authelia, oauth2-proxy…) before anything reaches the app." },
  { value: "basic_auth", label: "Password prompt", hint: "Asks for a user name and password." },
  { value: "ip_allow_list", label: "Allowed IP addresses", hint: "Only these IP addresses get through; everyone else is refused." },
  { value: "headers", label: "HTTP headers", hint: "Adds or removes HTTP headers on requests and responses." },
  { value: "rate_limit", label: "Request limit", hint: "Limits requests per second for each visitor; extra requests are blocked." },
  { value: "redirect_regex", label: "Redirect", hint: "Sends visitors to another address when the URL matches a pattern." },
]

export function kindLabel(kind: string): string {
  return KINDS.find((k) => k.value === kind)?.label ?? kind
}

/** Everything a middleware form edits, as text where the user types lists. */
export interface MiddlewareDraft {
  name: string
  description: string
  kind: MiddlewareKind
  address: string
  responseHeaders: string
  requestHeaders: string
  sourceRange: string
  request: string
  response: string
  average: number | null
  burst: number | null
  regex: string
  replacement: string
  permanent: boolean
}

export function emptyDraft(kind: MiddlewareKind = "forward_auth"): MiddlewareDraft {
  return {
    name: "",
    description: "",
    kind,
    address: "",
    responseHeaders: "Remote-User\nRemote-Email\nRemote-Groups",
    requestHeaders: "",
    sourceRange: "",
    request: "",
    response: "",
    average: 20,
    burst: 50,
    regex: "",
    replacement: "",
    permanent: true,
  }
}

/** Entries of a list typed one per line (or separated by commas or spaces). */
export function parseList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean)
}

/** `Name: value` lines to a header map (an empty value removes the header). */
export function parseHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split("\n")) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const at = trimmed.indexOf(":")
    if (at < 0) out[trimmed] = ""
    else out[trimmed.slice(0, at).trim()] = trimmed.slice(at + 1).trim()
  }
  return out
}

export function headersText(headers: Record<string, string> | undefined): string {
  return Object.entries(headers ?? {})
    .map(([name, value]) => `${name}: ${value}`)
    .join("\n")
}

/** A draft from a stored middleware's configuration. */
export function draftFrom(name: string, description: string, config: MiddlewareConfig): MiddlewareDraft {
  const d = { ...emptyDraft(config.type), name, description }
  switch (config.type) {
    case "forward_auth":
      return {
        ...d,
        address: config.address,
        responseHeaders: (config.auth_response_headers ?? []).join("\n"),
        requestHeaders: (config.auth_request_headers ?? []).join("\n"),
      }
    case "ip_allow_list":
      return { ...d, sourceRange: config.source_range.join("\n") }
    case "headers":
      return { ...d, request: headersText(config.request), response: headersText(config.response) }
    case "rate_limit":
      return { ...d, average: config.average, burst: config.burst }
    case "redirect_regex":
      return { ...d, regex: config.regex, replacement: config.replacement, permanent: config.permanent ?? false }
    default:
      return d
  }
}

/** The typed configuration a draft sends (`basic_auth` users travel separately). */
export function configFrom(d: MiddlewareDraft): MiddlewareConfig {
  switch (d.kind) {
    case "forward_auth":
      return {
        type: "forward_auth",
        address: d.address.trim(),
        auth_response_headers: parseList(d.responseHeaders),
        auth_request_headers: parseList(d.requestHeaders),
      }
    case "basic_auth":
      return { type: "basic_auth" }
    case "ip_allow_list":
      return { type: "ip_allow_list", source_range: parseList(d.sourceRange) }
    case "headers":
      return { type: "headers", request: parseHeaders(d.request), response: parseHeaders(d.response) }
    case "rate_limit":
      return { type: "rate_limit", average: d.average ?? 0, burst: d.burst ?? 0 }
    case "redirect_regex":
      return { type: "redirect_regex", regex: d.regex.trim(), replacement: d.replacement.trim(), permanent: d.permanent }
  }
}

/** One line describing what a middleware does. */
export function summary(config: MiddlewareConfig): string {
  switch (config.type) {
    case "forward_auth": {
      let host = config.address
      try {
        host = new URL(config.address).host
      } catch {
        // Keep the address as typed.
      }
      const copied = config.auth_response_headers?.length ?? 0
      return `Asks ${host}${copied ? ` · passes ${copied} ${copied === 1 ? "header" : "headers"} on` : ""}`
    }
    case "basic_auth": {
      const n = config.users?.length ?? 0
      return `${n} ${n === 1 ? "user" : "users"}`
    }
    case "ip_allow_list": {
      const n = config.source_range.length
      return `${n} allowed ${n === 1 ? "range" : "ranges"}`
    }
    case "headers": {
      const n = Object.keys(config.request ?? {}).length + Object.keys(config.response ?? {}).length
      return `${n} ${n === 1 ? "header" : "headers"}`
    }
    case "rate_limit":
      return `${config.average} requests per second per visitor, short bursts up to ${config.burst}`
    case "redirect_regex":
      return `${config.permanent ? "Permanent" : "Temporary"} redirect to ${config.replacement}`
  }
}

/** `list` with the entry at `index` moved by `delta` (clamped; unchanged when it can't move). */
export function move<T>(list: readonly T[], index: number, delta: number): T[] {
  const to = index + delta
  if (index < 0 || index >= list.length || to < 0 || to >= list.length) return [...list]
  const next = [...list]
  const [item] = next.splice(index, 1)
  next.splice(to, 0, item as T)
  return next
}

/** How Kubeify’s web router talks to a domain's app, in words. */
export function upstreamLabel(scheme: string | undefined, insecure: boolean | undefined): string | null {
  if (scheme !== "https") return null
  return insecure ? "HTTPS to the app (certificate not checked)" : "HTTPS to the app"
}

/** The setup line a domain form shows: a CNAME to the shared address when Kubeify has one. */
export function dnsInstruction(ingress: string | null | undefined, anyServer: boolean | undefined): string {
  if (ingress) return `At your domain provider, add a CNAME record for the name pointing at ${ingress}${anyServer ? ". Every Kubeify server then routes it to this app" : ""}.`
  if (anyServer) return "At your domain provider, add an A or AAAA record pointing at any Kubeify server (or a CNAME to a name that does). Every server then routes it to this app."
  return "At your domain provider, add an A or AAAA record for the name pointing at this app’s server first. A CNAME to another name works too."
}
