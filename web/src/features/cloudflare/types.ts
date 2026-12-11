import type { components } from "@/lib/api/schema"

type Schemas = components["schemas"]

export type CloudflareConnection = Schemas["CloudflareConnectionView"]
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
  { key: "ssl_certificates", short: "Origin certs" },
  { key: "config_rules", short: "SSL rules" },
  { key: "zone_settings", short: "Settings" },
  { key: "custom_hostnames", short: "Customer domains" },
]
