import type { components } from "@/lib/api/schema"

type Schemas = components["schemas"]

export type Certificate = Schemas["CertificateView"]
export type CertificateResult = Schemas["CertificateResult"]
export type DnsProvider = Schemas["DnsProviderView"]
export type ProviderKind = Schemas["ProviderKindView"]
export type AcmeSettings = Schemas["AcmeSettingsView"]
export type HostCertStatus = Schemas["HostCertStatus"]
export type ProviderTestResult = Schemas["ProviderTestResult"]

// Where certificates and DNS providers live: an org, or the instance (panel domain, instance-wide wildcards).
export type CertScope = { kind: "org"; orgId: string } | { kind: "instance" }

export function certificatesPath(scope: CertScope): string {
  return scope.kind === "org" ? `/orgs/${scope.orgId}/certificates` : "/instance/certificates"
}

export function providersPath(scope: CertScope): string {
  return scope.kind === "org" ? `/orgs/${scope.orgId}/dns-providers` : "/instance/dns-providers"
}
