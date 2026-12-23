import type { components } from "@/lib/api/schema"

type Schemas = components["schemas"]

export type CloudflareConnection = Schemas["CloudflareConnectionView"]
export type CloudflareConnectionList = Schemas["CloudflareConnectionList"]
export type OrgNamesNotice = Schemas["CloudflareOrgNamesNotice"]
export type CloudflareZone = Schemas["CloudflareZone"]
export type CapabilitySummary = Schemas["CloudflareCapabilitySummary"]
export type Capability = Schemas["CloudflareCapability"]
export type Grant = Schemas["CloudflareGrant"]
export type TokenTemplate = Schemas["CloudflareTokenTemplate"]

// Where a connection lives: an org (provider:manage) or the instance (instance admins).
export type CloudflareScope = { kind: "org"; orgId: string } | { kind: "instance" }

export function connectionsPath(scope: CloudflareScope): string {
  return scope.kind === "org" ? `/orgs/${scope.orgId}/cloudflare-connections` : "/instance/cloudflare-connections"
}

export function connectionPath(id: string): string {
  return `/cloudflare-connections/${id}`
}

// Display order of the capabilities (the API sends them in this order too).
export const CAPABILITIES: readonly { key: Capability; short: string }[] = [
  { key: "dns_records", short: "DNS" },
  { key: "ssl_certificates", short: "Origin certificates" },
  { key: "config_rules", short: "SSL rules" },
  { key: "zone_settings", short: "Settings" },
  { key: "custom_hostnames", short: "Customer domains" },
]

// Managed DNS records (decision n78).
export type CloudflareDnsName = Schemas["CloudflareDnsName"]
export type CloudflareZoneState = Schemas["CloudflareZoneState"]
export type ProxyChoice = Schemas["CloudflareProxyChoice"]
export type InstanceCloudflareDns = Schemas["InstanceCloudflareDns"]
export type OrgCloudflareDns = Schemas["OrgCloudflareDns"]
export type CloudflareFallbackReview = Schemas["CloudflareFallbackReview"]

export function managedDnsPath(scope: CloudflareScope): string {
  return scope.kind === "org" ? `/orgs/${scope.orgId}/cloudflare/dns` : "/instance/cloudflare/dns"
}

export const PROXY_OPTIONS: readonly { value: ProxyChoice; label: string }[] = [
  { value: "auto", label: "Automatic" },
  { value: "on", label: "Through Cloudflare (orange cloud)" },
  { value: "off", label: "Direct (DNS only, grey cloud)" },
]

// What a managed name's state means, in a few words.
export function managedNameLabel(n: CloudflareDnsName): { tone: "success" | "warning" | "danger" | "idle" | "progress"; label: string } {
  switch (n.state) {
    case "ok":
      return n.proxied_live
        ? { tone: "success", label: n.certificate === "origin_ca" ? "Through Cloudflare · origin certificate" : "Through Cloudflare" }
        : { tone: "idle", label: n.adopted_dns_only ? "Direct (DNS only) · adopted" : "Direct (DNS only)" }
    case "waiting":
      if (n.proxied && !n.proxied_live && n.records.length === 0) return { tone: "progress", label: "Not published yet" }
      return { tone: "progress", label: n.proxied && !n.proxied_live ? "Switching to Cloudflare" : n.proxied_live && !n.proxied ? "Switching to direct" : "Waiting" }
    case "blocked":
      return { tone: "danger", label: n.records.length === 0 ? "Not published · action needed" : "Direct (DNS only) · action needed" }
    case "released":
      return { tone: "idle", label: n.proxied_live ? "Not managed · through Cloudflare" : "Not managed" }
    case "conflict":
      return { tone: "warning", label: "Records Kubeify didn’t create" }
    case "missing_permission":
      return { tone: "danger", label: "Permission missing" }
    case "error":
      return { tone: "danger", label: "Couldn’t update" }
    default:
      return { tone: "progress", label: "Updating" }
  }
}

export const NAME_KIND_LABEL: Record<string, string> = {
  domain: "App domain",
  alias: "www alias",
  database: "Database domain",
  base: "Generated addresses",
  ingress: "Shared address",
  panel: "Dashboard address",
  panel_pending: "Next dashboard address",
  fallback: "Customer domains fallback",
}

// Which client certificate the servers check for a proxied name (Authenticated Origin Pulls).
export const ORIGIN_PULL_LABEL = {
  own: "Kubeify’s own certificate",
  shared: "Cloudflare’s shared certificate",
  none: "Off",
} as const

export function conflictsPath(connectionId: string): string {
  return `/cloudflare-connections/${connectionId}/conflicts`
}
