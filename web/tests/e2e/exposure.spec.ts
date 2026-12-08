import { expect, test } from "@playwright/test"
import { exposure, exposureLabel } from "../../src/features/resources/exposure"
import type { Domain, Resource } from "../../src/lib/api/types"

// The exposure label (decision n56): a domain, a published host port or the host's network make a resource public;
// nothing else does. Pure, so no page is opened.

type Reach = Pick<Resource, "spec" | "ports">

const app = (spec: Partial<Resource["spec"]> = {}, ports: Resource["ports"] = []): Reach => ({ spec: { ports: [{ container_port: 8080 }], ...spec } as Resource["spec"], ports })
const domain = (hostname: string, kind = "custom") => ({ hostname, kind, path_prefix: "/", url: `https://${hostname}` }) as Domain
const none = { domains: [] }

test("an app with no domain, published port or host network is private", () => {
  const value = exposure(app(), none)
  expect(value).toEqual({ kind: "private" })
  expect(exposureLabel(value as Exclude<typeof value, { kind: "public-domain" }>)).toBe("Private")
  expect(exposure(app(), undefined).kind).toBe("private")
})

test("a domain wins: its own name before a generated one, never a wildcard", () => {
  const value = exposure(app({ host_network: true }), { domains: [domain("*.shop.example"), domain("web-production-shop.apps.example", "generated"), domain("shop.example")] })
  expect(value.kind).toBe("public-domain")
  expect(value.kind === "public-domain" && value.domain.hostname).toBe("shop.example")
  const generated = exposure(app(), { domains: [domain("*.shop.example"), domain("web-production-shop.apps.example", "generated")] })
  expect(generated.kind === "public-domain" && generated.domain.hostname).toBe("web-production-shop.apps.example")
  expect(exposure(app(), { domains: [domain("*.shop.example")] }).kind).toBe("private")
})

test("a published port is public at the server's address", () => {
  // Allocated host ports are what the server listens on.
  const allocated = exposure(app({}, [{ host_port: 8080, container_port: 80, protocol: "tcp" }]), none)
  expect(allocated).toEqual({ kind: "public-port", ports: [8080] })
  expect(exposureLabel(allocated as { kind: "public-port"; ports: number[] })).toBe("Public on port 8080")
  // Before placement, the spec's requested port.
  const requested = exposure(app({ ports: [{ container_port: 80, publish: { host_port: 9000 } }, { container_port: 81, publish: { host_port: 9001 } }] }), none)
  expect(requested).toEqual({ kind: "public-port", ports: [9000, 9001] })
  expect(exposureLabel(requested as { kind: "public-port"; ports: number[] })).toBe("Public on ports 9000, 9001")
  // A port published without a number gets one from the server's range: still public.
  const unnumbered = exposure(app({ ports: [{ container_port: 80, publish: {} }] }), none)
  expect(unnumbered).toEqual({ kind: "public-port", ports: [] })
  expect(exposureLabel(unnumbered as { kind: "public-port"; ports: number[] })).toBe("Public on a published port")
})

test("the host's network is public", () => {
  const value = exposure(app({ host_network: true }), none)
  expect(value).toEqual({ kind: "public-host-network" })
  expect(exposureLabel(value as { kind: "public-host-network" })).toBe("Public (host network)")
})
