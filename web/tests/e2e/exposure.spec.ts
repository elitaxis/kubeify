import { expect, test } from "@playwright/test"
import { exposure, exposureLabel, needsDomainsForExposure, servicesPhrase, type Exposure, type Reachable } from "../../src/features/resources/exposure"
import type { Domain, Resource, ResourceExposure } from "../../src/lib/api/types"

// The exposure label (decision n56): a domain, a published host port or the host's network make a resource public;
// nothing else does. The server resolves it (`resource.exposure`, covered by the Rust tests, compose services
// included); the page reads that, and falls back to the resource's own fields and its domain list when a control
// plane older than the page left it out. Pure, so no page is opened.

type NoDomain = Exclude<Exposure, { domain: unknown }>

const app = (spec: Partial<Resource["spec"]> = {}, ports: Resource["ports"] = [], resolved?: ResourceExposure): Reachable => ({
  spec: { ports: [{ container_port: 8080 }], ...spec } as Resource["spec"],
  ports,
  ...(resolved ? { exposure: resolved } : {}),
})
const domain = (hostname: string, kind = "custom") => ({ id: hostname, hostname, kind, path_prefix: "/", url: `https://${hostname}` }) as Domain
const none = { domains: [] }

test("the server's answer wins, compose services included", () => {
  // A compose stack whose agent service runs on the host's network: its spec alone says nothing.
  const stack = app({ source: { type: "compose", inline: "services: {}" } } as Partial<Resource["spec"]>, [], {
    kind: "public-host-network",
    ports: [],
    services: ["agent"],
  })
  expect(needsDomainsForExposure(stack)).toBe(false)
  const value = exposure(stack)
  expect(value).toEqual({ kind: "public-host-network", services: ["agent"] })
  expect(exposureLabel(value as NoDomain)).toBe("Public (uses the server’s network)")
  expect(servicesPhrase(["agent"])).toBe("the agent service")
  expect(servicesPhrase(["web", "admin", "api"])).toBe("the web, admin and api services")
  expect(servicesPhrase([])).toBeNull()

  const named = exposure(
    app({}, [], {
      kind: "public-domain",
      domain: { id: "d1", hostname: "shop.example", path_prefix: "/", kind: "custom", may_be_public: false, url: "https://shop.example" },
      ports: [],
      services: [],
    }),
    none,
  )
  expect(named.kind === "public-domain" && named.domain.hostname).toBe("shop.example")
  // A private answer isn't second-guessed by a stale domain list.
  expect(exposure(app({}, [], { kind: "private", ports: [], services: [] }), { domains: [domain("old.example")] }).kind).toBe("private")
  expect(exposure(app({}, [], { kind: "public-port", ports: [8080], services: [] })) as NoDomain).toEqual({ kind: "public-port", ports: [8080], services: [] })
})

test("fallback: an app with no domain, published port or host network is private", () => {
  expect(needsDomainsForExposure(app())).toBe(true)
  const value = exposure(app(), none)
  expect(value).toEqual({ kind: "private" })
  expect(exposureLabel(value as NoDomain)).toBe("Private")
  expect(exposure(app(), undefined).kind).toBe("private")
})

test("fallback: a domain wins, its own name before a generated one, a wildcard only when alone", () => {
  const value = exposure(app({ host_network: true }), { domains: [domain("*.shop.example"), domain("web-production-shop.apps.example", "generated"), domain("shop.example")] })
  expect(value.kind).toBe("public-domain")
  expect(value.kind === "public-domain" && value.domain.hostname).toBe("shop.example")
  const generated = exposure(app(), { domains: [domain("*.shop.example"), domain("web-production-shop.apps.example", "generated")] })
  expect(generated.kind === "public-domain" && generated.domain.hostname).toBe("web-production-shop.apps.example")
  // A wildcard alone still routes every name under it: public, shown as the wildcard.
  const wildcard = exposure(app(), { domains: [domain("*.shop.example")] })
  expect(wildcard.kind === "public-domain" && wildcard.domain.hostname).toBe("*.shop.example")
})

test("fallback: a published port is public at the server's address", () => {
  // Allocated host ports are what the server listens on.
  const allocated = exposure(app({}, [{ host_port: 8080, container_port: 80, protocol: "tcp" }]), none)
  expect(allocated).toEqual({ kind: "public-port", ports: [8080], services: [] })
  expect(exposureLabel(allocated as NoDomain)).toBe("Public on port 8080")
  // Before placement, the spec's requested port.
  const requested = exposure(app({ ports: [{ container_port: 80, publish: { host_port: 9000 } }, { container_port: 81, publish: { host_port: 9001 } }] }), none)
  expect(requested).toEqual({ kind: "public-port", ports: [9000, 9001], services: [] })
  expect(exposureLabel(requested as NoDomain)).toBe("Public on ports 9000, 9001")
  // A port published without a number gets one from the server's range: still public.
  const unnumbered = exposure(app({ ports: [{ container_port: 80, publish: {} }] }), none)
  expect(unnumbered).toEqual({ kind: "public-port", ports: [], services: [] })
  expect(exposureLabel(unnumbered as NoDomain)).toBe("Public on a published port")
})

test("fallback: the host's network is public", () => {
  const value = exposure(app({ host_network: true }), none)
  expect(value).toEqual({ kind: "public-host-network", services: [] })
  expect(exposureLabel(value as NoDomain)).toBe("Public (uses the server’s network)")
})
