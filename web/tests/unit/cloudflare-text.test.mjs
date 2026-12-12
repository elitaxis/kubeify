// Unit tests for the Cloudflare screens' pure helpers (`pnpm test:unit`; Node runs the TypeScript modules directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { groupLine, leavesCustomerDomains, leftAtCloudflare, resourcesInUse } from "../../src/features/cloudflare/left-at-cloudflare.ts"
import { dnsAdvice, sentenceStart, zoneOf } from "../../src/features/cloudflare/text.ts"

// The problem's `left_at_cloudflare` as the server sends it (Leftovers::audit in crates/server/src/api/cloudflare.rs).
const left = {
  dns_records: [
    { hostname: "umbrella.acme.dev", zone_id: "z1", record_ids: ["r1"] },
    { hostname: "www.acme-labs.io", zone_id: "z2", record_ids: ["r2", "r3"] },
  ],
  released_names: ["old.acme.dev"],
  zones: [
    { zone_id: "z1", zone_name: "acme.dev", rule_ids: ["x"], client_certificate_ids: [] },
    { zone_id: "z2", zone_name: "acme-labs.io", rule_ids: [], client_certificate_ids: ["c"] },
  ],
  origin_ca_certificates: [{ name: "umbrella.acme.dev", cloudflare_id: "1" }],
  zone_settings: [{ zone_id: "z1", zone_name: "acme.dev", setting: "tls_client_auth", value_before: "off" }],
  customer_domain_zones: [],
  customer_domain_ssl_rules: [],
  custom_hostnames: [],
}

test("the refusal's structured list becomes one line per kind of object, never the API detail", () => {
  const groups = leftAtCloudflare(left)
  assert.deepEqual(
    groups.map((g) => g.kind),
    ["dns_records", "released_names", "zones", "origin_ca_certificates", "zone_settings"],
  )
  assert.equal(groupLine(groups[0]), "DNS records: umbrella.acme.dev, www.acme-labs.io")
  assert.equal(groupLine(groups[1]), "DNS records Kubeify no longer updates: old.acme.dev")
  assert.equal(groupLine(groups[2]), "SSL rules or origin-pull certificates in zones: acme.dev, acme-labs.io")
  assert.equal(groupLine(groups[4]), "Zone settings Kubeify changed: Authenticated Origin Pulls in acme.dev (was off)")
  for (const g of groups) assert.doesNotMatch(groupLine(g), /leave_at_cloudflare|Conflict/)
  assert.equal(leavesCustomerDomains(groups), false)
})

test("stuck customer domains say why; long lists are shortened", () => {
  const groups = leftAtCloudflare({
    custom_hostnames: [
      { hostname: "shop.alice.net", stuck: true, blocked: "auth" },
      { hostname: "shop.bob.net", stuck: true, blocked: "zone_gone" },
      { hostname: "shop.carol.net", stuck: false },
    ],
    dns_records: Array.from({ length: 9 }, (_, i) => ({ hostname: `n${i}.acme.dev` })),
  })
  const hostnames = groups.find((g) => g.kind === "custom_hostnames")
  assert.deepEqual(hostnames?.names, ["shop.alice.net (Cloudflare refuses the token)", "shop.bob.net (the zone is gone)", "shop.carol.net"])
  assert.equal(leavesCustomerDomains(groups), true)
  assert.match(groupLine(groups[0]), /n5\.acme\.dev and 3 more$/)
})

test("zone settings: unknown keys as they are, a non-scalar previous value left out", () => {
  const groups = leftAtCloudflare({
    zone_settings: [
      { zone_id: "z9", setting: "some_setting", value_before: { a: 1 } },
      { zone_name: "acme.dev", setting: "tls_client_auth", value_before: false },
      { zone_name: "acme.dev" },
    ],
  })
  assert.deepEqual(groups[0]?.names, ["some_setting in z9", "Authenticated Origin Pulls in acme.dev (was false)"])
})

test("org deletion: released names are listed next to what stays", () => {
  const groups = leftAtCloudflare({ dns_records: [{ hostname: "a.acme.dev" }], released_names: ["b.acme.dev", "b.acme.dev"] })
  assert.deepEqual(
    groups.map((g) => [g.kind, g.names]),
    [
      ["dns_records", ["a.acme.dev"]],
      ["released_names", ["b.acme.dev"]],
    ],
  )
})

test("a customer_domains_in_use refusal names its resources", () => {
  assert.deepEqual(resourcesInUse([{ id: "r1", name: "storefront" }, { id: "r2" }, { name: "no id" }, null, "x"]), [
    { id: "r1", name: "storefront" },
    { id: "r2", name: "r2" },
  ])
  assert.deepEqual(resourcesInUse(undefined), [])
})

test("missing or malformed lists give no groups", () => {
  assert.deepEqual(leftAtCloudflare(undefined), [])
  assert.deepEqual(leftAtCloudflare("text"), [])
  assert.deepEqual(leftAtCloudflare({ dns_records: "x", zones: [null, 3] }), [])
})

test("messages start with a capital, host names keep their case", () => {
  assert.equal(sentenceStart("not verified end to end yet (checked again every 10 minutes)"), "Not verified end to end yet (checked again every 10 minutes)")
  assert.equal(sentenceStart("shop.acme.dev carries customer domains"), "shop.acme.dev carries customer domains")
  assert.equal(sentenceStart("_cf-custom-hostname.x is missing"), "_cf-custom-hostname.x is missing")
  assert.equal(sentenceStart("  "), "")
  assert.equal(sentenceStart(null), "")
})

test("a name managed at Cloudflare needs no record by hand", () => {
  assert.equal(zoneOf("api.acme.dev", ["acme.dev", "dev"]), "acme.dev")
  assert.equal(zoneOf("*.acme.dev", ["acme.dev"]), "acme.dev")
  assert.equal(zoneOf("acme.dev", ["acme.dev"]), "acme.dev")
  assert.equal(zoneOf("notacme.dev", ["acme.dev"]), undefined)
  assert.equal(zoneOf("", ["acme.dev"]), undefined)
  assert.match(dnsAdvice("acme.dev", "Point the name at x with a CNAME record."), /^Kubeify creates/)
  assert.doesNotMatch(dnsAdvice("acme.dev", "Point the name at x with a CNAME record."), /CNAME/)
  assert.equal(dnsAdvice(undefined, "Point the name at x."), "Point the name at x.")
})
