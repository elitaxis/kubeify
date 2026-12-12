// What a refused disconnect or org deletion would leave at Cloudflare (the problem's `left_at_cloudflare`, n78/n79),
// as one line per kind of object for the "… anyway" dialogs. The detail text of the refusal is for API clients; the
// dialogs list these instead. No React and no `@/` runtime imports, so the unit tests run this file directly.

export interface LeftGroup {
  kind: string
  label: string
  names: string[]
}

type Json = Record<string, unknown>

function list(value: unknown): Json[] {
  return Array.isArray(value) ? value.filter((v): v is Json => typeof v === "object" && v !== null) : []
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined
}

function unique(names: (string | undefined)[]): string[] {
  return [...new Set(names.filter((n): n is string => Boolean(n)))]
}

// Why a customer domain's removal can't succeed, in a few words.
function stuckWhy(entry: Json): string {
  switch (entry.blocked) {
    case "auth":
      return "Cloudflare refuses the token"
    case "zone_gone":
      return "the zone is gone"
    default:
      return "removal keeps failing"
  }
}

// Zone-wide settings Kubeify changed, by their Cloudflare key; unknown keys are shown as they are.
const settingNames: Record<string, string> = { tls_client_auth: "Authenticated Origin Pulls" }

// "Authenticated Origin Pulls in acme.dev (was off)".
function zoneSetting(entry: Json): string | undefined {
  const setting = text(entry.setting)
  if (!setting) return undefined
  const zone = text(entry.zone_name) ?? text(entry.zone_id)
  // Any JSON value at Cloudflare; a scalar ("off") is shown, anything else isn't.
  const raw = entry.value_before
  const before = typeof raw === "number" || typeof raw === "boolean" ? String(raw) : text(raw)
  return `${settingNames[setting] ?? setting}${zone ? ` in ${zone}` : ""}${before ? ` (was ${before})` : ""}`
}

// One group per kind of object, in the order a person reads them; empty kinds are left out. Unknown or malformed
// input gives no groups (the caller then says it generally).
export function leftAtCloudflare(value: unknown): LeftGroup[] {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return []
  const v = value as Json
  const groups: LeftGroup[] = []
  const push = (kind: string, label: string, names: string[]) => {
    if (names.length) groups.push({ kind, label, names })
  }
  push("dns_records", "DNS records", unique(list(v.dns_records).map((r) => text(r.hostname))))
  push(
    "released_names",
    "DNS records Kubeify no longer updates",
    unique(Array.isArray(v.released_names) ? v.released_names.map((n) => text(n)) : []),
  )
  push("zones", "SSL rules or origin-pull certificates in zones", unique(list(v.zones).map((z) => text(z.zone_name) ?? text(z.zone_id))))
  push("origin_ca_certificates", "Origin CA certificates", unique(list(v.origin_ca_certificates).map((c) => text(c.name) ?? text(c.cloudflare_id))))
  push("zone_settings", "Zone settings Kubeify changed", unique(list(v.zone_settings).map(zoneSetting)))
  push("customer_domain_zones", "Customer domains setup (fallback origin) in zones", unique(list(v.customer_domain_zones).map((z) => text(z.zone_name) ?? text(z.zone_id))))
  push("customer_domain_ssl_rules", "SSL Full rules for customer domains in zones", unique(list(v.customer_domain_ssl_rules).map((z) => text(z.zone_name) ?? text(z.zone_id))))
  const hostnames = list(v.custom_hostnames)
  push(
    "custom_hostnames",
    "Customer domains",
    unique(hostnames.map((h) => (text(h.hostname) ? `${text(h.hostname)}${h.stuck === true ? ` (${stuckWhy(h)})` : ""}` : undefined))),
  )
  return groups
}

// The resources a `customer_domains_in_use` refusal names (its `resources` extension): turn customer domains off in
// them before disconnecting. Malformed entries are dropped.
export interface ResourceRef {
  id: string
  name: string
}

export function resourcesInUse(value: unknown): ResourceRef[] {
  return list(value).flatMap((r) => {
    const id = text(r.id)
    return id ? [{ id, name: text(r.name) ?? id }] : []
  })
}

// Whether billed customer domains are among what stays.
export function leavesCustomerDomains(groups: readonly LeftGroup[]): boolean {
  return groups.some((g) => g.kind === "custom_hostnames")
}

// "DNS records: a.example.com, b.example.com and 3 more" — the audit entry lists every object with its Cloudflare ID.
export function groupLine(group: LeftGroup, max = 6): string {
  const shown = group.names.slice(0, max)
  const rest = group.names.length - shown.length
  return `${group.label}: ${shown.join(", ")}${rest > 0 ? ` and ${rest} more` : ""}`
}
