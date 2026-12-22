import type { components } from "@/lib/api/schema"

type Schemas = components["schemas"]

export type Certificate = Schemas["CertificateView"]
export type CertificateResult = Schemas["CertificateResult"]
export type DnsProvider = Schemas["DnsProviderView"]
export type ProviderKind = Schemas["ProviderKindView"]
export type AcmeSettings = Schemas["AcmeSettingsView"]
export type HostCertStatus = Schemas["HostCertStatus"]
export type ProviderTestResult = Schemas["ProviderTestResult"]

// Where certificates and DNS providers live: an org, or the instance (the dashboard address, Kubeify-wide certificates).
export type CertScope = { kind: "org"; orgId: string } | { kind: "instance" }

export function certificatesPath(scope: CertScope): string {
  return scope.kind === "org" ? `/orgs/${scope.orgId}/certificates` : "/instance/certificates"
}

export function providersPath(scope: CertScope): string {
  return scope.kind === "org" ? `/orgs/${scope.orgId}/dns-providers` : "/instance/dns-providers"
}

// Where a certificate comes from, in a few words.
export function certSourceLabel(c: { source: string; auto?: boolean | null }): string {
  if (c.source === "custom") return "Uploaded"
  if (c.source === "origin_ca") return "Cloudflare Origin CA"
  return c.auto ? "Automatic" : "Ordered by you"
}
