import type { Domain, DomainList, Resource, ResourceExposure } from "@/lib/api/types"

// Who can reach a resource from outside its environment (decision n56): a domain (its own or a generated one), a
// published host port (`server-ip:port`, no domain needed) or the host's network (every port it listens on), also
// through a compose stack's services. A Tailscale-only domain (decision n94) opens from the tailnet alone and is never
// called public. Without any of them it is private. The server resolves it (`resource.exposure`,
// from the domains, allocated and requested ports, `host_network` and the stack's services); the panel header, the
// Overview, the canvas tile and the Domains tab all read that.

// A name only devices on the server's tailnet can open, by its own choice or its project's. A control plane older than
// this page says nothing about access: its names are all public.
export function isTailscaleOnly(domain: Partial<Pick<Domain, "effective_access">>): boolean {
  return domain.effective_access === "tailscale"
}

// `may_be_public` is missing from a control plane older than this page, and from the fallback below.
export type ExposedDomain = Omit<NonNullable<ResourceExposure["domain"]>, "may_be_public"> & { may_be_public?: boolean }

export type Exposure =
  | { kind: "public-domain"; domain: ExposedDomain }
  | { kind: "tailscale-domain"; domain: ExposedDomain }
  | { kind: "public-port"; ports: readonly number[]; services: readonly string[] }
  | { kind: "public-host-network"; services: readonly string[] }
  | { kind: "private" }

// What `exposure` reads. `exposure` is missing only from a control plane older than this page (during a rolling
// update) or from test doubles; then the fallback below needs the resource's domain list.
export type Reachable = Pick<Resource, "spec" | "ports"> & { exposure?: ResourceExposure | null }

export function exposure(resource: Reachable, domains?: Pick<DomainList, "domains">): Exposure {
  const resolved = resource.exposure
  if (resolved) {
    switch (resolved.kind) {
      case "public-domain":
      case "tailscale-domain":
        if (resolved.domain) return { kind: resolved.kind, domain: resolved.domain }
        break
      case "public-port":
        return { kind: "public-port", ports: resolved.ports, services: resolved.services }
      case "public-host-network":
        return { kind: "public-host-network", services: resolved.services }
      case "private":
        return { kind: "private" }
    }
  }
  return fallback(resource, domains)
}

// The resource needs its domain list for the fallback (it has no `exposure`).
export function needsDomainsForExposure(resource: Reachable): boolean {
  return !resource.exposure
}

// A wildcard name (`*.example.com`) routes every name under it, so it makes a resource public, but it isn't an address
// anyone can open: show it as text, not a link.
export function isWildcard(domain: Pick<ExposedDomain, "hostname">): boolean {
  return domain.hostname.startsWith("*.")
}

// The domain to show as the address: a public name before a Tailscale-only one, and among those its first own name,
// else its generated one, else a wildcard when that is all it has. (The server makes the same choice.)
function addressDomain(list: Pick<DomainList, "domains"> | undefined): Domain | undefined {
  const every = list?.domains ?? []
  const open = every.filter((domain) => !isTailscaleOnly(domain))
  const all = open.length ? open : every
  const domains = all.filter((domain) => !isWildcard(domain))
  return domains.find((item) => item.kind === "custom") ?? domains[0] ?? all[0]
}

// Without the server's answer: the resource's own fields only (compose services' `network_mode` and ports aren't
// visible here, so a stack reads from its domains and allocated ports alone).
function fallback(resource: Reachable, domains: Pick<DomainList, "domains"> | undefined): Exposure {
  const domain = addressDomain(domains)
  const published = publishedAtServer(resource)
  if (domain && !(isTailscaleOnly(domain) && published)) return { kind: isTailscaleOnly(domain) ? "tailscale-domain" : "public-domain", domain: { id: domain.id, hostname: domain.hostname, path_prefix: domain.path_prefix, kind: domain.kind, url: domain.url } }
  return published ?? { kind: "private" }
}

// Open at the server's address, without a domain.
function publishedAtServer(resource: Reachable): Exposure | null {
  if (resource.spec.host_network) return { kind: "public-host-network", services: [] }
  const allocated = (resource.ports ?? []).map((port) => port.host_port)
  const requested = (resource.spec.ports ?? []).filter((port) => port.publish)
  if (allocated.length === 0 && requested.length === 0) return null
  const ports = allocated.length ? allocated : requested.flatMap((port) => (port.publish?.host_port ? [port.publish.host_port] : []))
  return { kind: "public-port", ports: [...new Set(ports)].sort((a, b) => a - b), services: [] }
}

// The short label for a public exposure without a domain, or "Private".
export function exposureLabel(value: Exclude<Exposure, { domain: ExposedDomain }>): string {
  switch (value.kind) {
    case "public-host-network":
      return "Public (uses the server’s network)"
    case "public-port":
      if (value.ports.length === 0) return "Public on a published port"
      return value.ports.length === 1 ? `Public on port ${value.ports[0]}` : `Public on ports ${value.ports.join(", ")}`
    case "private":
      return "Private"
  }
}

// "the web service" / "the web and admin services", for a stack whose services make it public.
export function servicesPhrase(services: readonly string[]): string | null {
  if (services.length === 0) return null
  const names = services.length === 1 ? services[0] : `${services.slice(0, -1).join(", ")} and ${services[services.length - 1]}`
  return `the ${names} service${services.length === 1 ? "" : "s"}`
}

// Whether visitors reach this app at the name: a name whose zone a Cloudflare connection manages answers here once
// Kubeify's record is published, never while records Kubeify didn't create hold it. Other names are taken as set up.
export function answersHere(domain: Pick<Domain, "hostname" | "cloudflare">): boolean {
  const managed = (domain.cloudflare ?? []).find((n) => n.hostname === domain.hostname)
  if (!managed) return true
  if (managed.state === "conflict") return false
  return managed.records.length > 0 || managed.proxied_live
}

// The address the header shows: the server's choice, unless the domain list says it doesn't answer here (a name in
// conflict at Cloudflare, or not published yet); then the first name that does (own names first) for the same people:
// a Tailscale-only name never stands in for a public one. `answers` is false when none does, and the name is shown as
// text, not as a link.
export function shownDomain(resolved: ExposedDomain, list: Pick<DomainList, "domains"> | undefined): { domain: ExposedDomain; answers: boolean } {
  const all = list?.domains
  const chosen = all?.find((d) => d.id === resolved.id)
  if (!all || !chosen || answersHere(chosen)) return { domain: resolved, answers: true }
  const live = all.filter((d) => !isWildcard(d) && isTailscaleOnly(d) === isTailscaleOnly(chosen) && answersHere(d))
  const next = live.find((d) => d.kind === "custom") ?? live[0]
  if (!next) return { domain: resolved, answers: false }
  return { domain: { id: next.id, hostname: next.hostname, path_prefix: next.path_prefix, kind: next.kind, url: next.url }, answers: true }
}
