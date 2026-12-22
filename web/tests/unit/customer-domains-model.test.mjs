// Unit tests for the customer domains helpers (`pnpm test:unit`; Node runs the TypeScript module directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { customerInstructions, customerRecords, words } from "../../src/features/resources/customer-domains-model.ts"

const hostname = {
  hostname: "store.alice.net",
  records: [
    { type: "CNAME", name: "store.alice.net", value: "shop.example.com", purpose: "routing", required: true },
    { type: "TXT", name: "_cf-custom-hostname.store.alice.net", value: "own", purpose: "ownership", required: false },
    { type: "TXT", name: "_acme-challenge.store.alice.net", value: "tok", purpose: "certificate", required: false },
  ],
}

test("the customer gets the CNAME, the optional ownership record, and only required certificate records", () => {
  assert.deepEqual(
    customerRecords(hostname).map((r) => r.purpose),
    ["routing", "ownership"],
  )
  const withTxt = { ...hostname, records: hostname.records.map((r) => (r.purpose === "certificate" ? { ...r, required: true } : r)) }
  assert.deepEqual(
    customerRecords(withTxt).map((r) => r.purpose),
    ["routing", "ownership", "certificate"],
  )
})

test("instructions are plain text with every record", () => {
  const text = customerInstructions(hostname)
  assert.match(text, /^To use store\.alice\.net/)
  assert.match(text, /CNAME {2}store\.alice\.net {2}→ {2}shop\.example\.com\n/)
  assert.match(text, /TXT {2}_cf-custom-hostname\.store\.alice\.net {2}→ {2}own \(optional/)
  assert.doesNotMatch(text, /_acme-challenge/)
  assert.equal(words("pending_validation"), "pending validation")
  assert.equal(words(null), "")
})

test("notes name the skipped certificate check, a failed end-to-end check and a stuck removal", async () => {
  const { hostnameNotes } = await import("../../src/features/resources/customer-domains-model.ts")
  const base = { state: "active", errors: [], last_error: null, ssl_exception: "none", check: { result: "reached", detail: "ok" }, cleanup: null }
  assert.deepEqual(hostnameNotes(base), [])
  assert.match(hostnameNotes({ ...base, ssl_exception: "on" })[0], /For this name only, Cloudflare doesn’t check/)
  assert.match(hostnameNotes({ ...base, check: { result: "edge_error", detail: "Cloudflare answered 403" } })[0], /Not verified end to end: Cloudflare answered 403/)
  for (const detail of ["Cloudflare answered 403", "Cloudflare answered 403."]) {
    assert.deepEqual(hostnameNotes({ ...base, check: { result: "edge_error", detail } }), ["Not verified end to end: Cloudflare answered 403."])
  }
  assert.deepEqual(hostnameNotes({ ...base, state: "pending", check: { result: "edge_error", detail: "x" } }), [])
  assert.match(hostnameNotes({ ...base, state: "deleting", cleanup: { blocked: "auth" } })[0], /refuses the connection’s token/)
  assert.match(hostnameNotes({ ...base, state: "deleting", cleanup: { blocked: "zone_gone" } })[0], /no longer in the Cloudflare account/)
  assert.deepEqual(hostnameNotes({ ...base, errors: ["a", "b"], last_error: "c" }), ["a b"])
})
