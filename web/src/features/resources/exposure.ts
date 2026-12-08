import type { Domain, DomainList, Resource } from "@/lib/api/types"

// Who can reach a resource, from everything that makes it reachable from outside its environment: a domain (its
// own or a generated one), a published host port (`server-ip:port`, no domain needed) or the host's network (every
// port it listens on). Without any of them it is private (decision n56). Pure, so it is shared by the panel header,
// the Overview, the canvas tile and the Domains tab, and tested on its own.

export type Exposure =
  | { kind: "public-domain"; domain: Domain }
  | { kind: "public-port"; ports: readonly number[] }
  | { kind: "public-host-network" }
  | { kind: "private" }

// The domain to show as the resource's public address: its first own name, else its generated one. Wildcards
// aren't an address anyone can open.
export function publicDomain(list: Pick<DomainList, "domains"> | undefined): Domain | undefined {
  const domains = (list?.domains ?? []).filter((domain) => !domain.hostname.startsWith("*."))
  return domains.find((item) => item.kind === "custom") ?? domains[0]
}

// Host ports the resource is published on: the ones allocated on its server, else the ones its spec asks for
// (a port with `publish` but no number gets one from the server's range when it's placed, so it can be unknown).
function publishedPorts(resource: Pick<Resource, "spec" | "ports">): { published: boolean; ports: number[] } {
  const allocated = (resource.ports ?? []).map((port) => port.host_port)
  const requested = (resource.spec.ports ?? []).filter((port) => port.publish)
  const ports = allocated.length ? allocated : requested.flatMap((port) => (port.publish?.host_port ? [port.publish.host_port] : []))
  return { published: allocated.length > 0 || requested.length > 0, ports: [...new Set(ports)].sort((a, b) => a - b) }
}

export function exposure(resource: Pick<Resource, "spec" | "ports">, domains: Pick<DomainList, "domains"> | undefined): Exposure {
  const domain = publicDomain(domains)
  if (domain) return { kind: "public-domain", domain }
  if (resource.spec.host_network) return { kind: "public-host-network" }
  const { published, ports } = publishedPorts(resource)
  if (published) return { kind: "public-port", ports }
  return { kind: "private" }
}

// The short label for a public exposure without a domain, or "Private".
export function exposureLabel(value: Exclude<Exposure, { kind: "public-domain" }>): string {
  switch (value.kind) {
    case "public-host-network":
      return "Public (host network)"
    case "public-port":
      if (value.ports.length === 0) return "Public on a published port"
      return value.ports.length === 1 ? `Public on port ${value.ports[0]}` : `Public on ports ${value.ports.join(", ")}`
    case "private":
      return "Private"
  }
}
