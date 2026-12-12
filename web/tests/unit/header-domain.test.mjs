// Unit tests for the address the resource header shows (`pnpm test:unit`; Node runs the TypeScript module directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { answersHere, shownDomain } from "../../src/features/resources/exposure.ts"

const managed = (hostname, state, records = []) => ({ hostname, state, records, proxied_live: false })
const domain = (id, hostname, kind, cloudflare = []) => ({ id, hostname, kind, path_prefix: "/", url: `https://${hostname}/`, cloudflare })

const api = domain("d1", "api.acme.dev", "custom", [managed("api.acme.dev", "conflict")])
const status = domain("d2", "status.acmestatus.com", "custom", [managed("status.acmestatus.com", "blocked")])
const legacy = domain("d3", "legacy.acme.dev", "custom", [managed("legacy.acme.dev", "ok", [{ type: "A", content: "203.0.113.10" }])])
const plain = domain("d4", "www.example.org", "custom")
const generated = domain("d5", "web-prod.apps.acme.cloud", "generated")
const exposed = (d) => ({ id: d.id, hostname: d.hostname, path_prefix: d.path_prefix, kind: d.kind, url: d.url })

test("a name held by records Kubeify didn't create, or not published yet, doesn't answer here", () => {
  assert.equal(answersHere(api), false)
  assert.equal(answersHere(status), false)
  assert.equal(answersHere(legacy), true)
  assert.equal(answersHere(plain), true)
})

test("the header skips a name in conflict for the next own name that answers", () => {
  assert.deepEqual(shownDomain(exposed(api), { domains: [api, status, generated, legacy] }), { domain: exposed(legacy), answers: true })
  assert.deepEqual(shownDomain(exposed(api), { domains: [api, generated] }), { domain: exposed(generated), answers: true })
  assert.deepEqual(shownDomain(exposed(api), { domains: [api, status] }), { domain: exposed(api), answers: false })
  // The server's choice stands when it answers, or before the list has loaded.
  assert.deepEqual(shownDomain(exposed(plain), { domains: [api, plain] }), { domain: exposed(plain), answers: true })
  assert.deepEqual(shownDomain(exposed(api), undefined), { domain: exposed(api), answers: true })
})
