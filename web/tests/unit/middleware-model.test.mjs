// Unit tests for named middlewares' form helpers and domain backend/DNS copy (`pnpm test:unit`; Node runs the
// TypeScript module directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { configFrom, dnsInstruction, draftFrom, emptyDraft, kindLabel, move, parseHeaders, parseList, summary, upstreamLabel } from "../../src/features/certs/middleware-model.ts"

test("lists and headers parse the way people type them", () => {
  assert.deepEqual(parseList("10.0.0.0/8\n 203.0.113.7, 198.51.100.0/24  \n\n"), ["10.0.0.0/8", "203.0.113.7", "198.51.100.0/24"])
  assert.deepEqual(parseHeaders("X-A: 1\nX-Remove\n  X-B :  two words  \n"), { "X-A": "1", "X-Remove": "", "X-B": "two words" })
})

test("a forward-auth draft round-trips through its typed configuration", () => {
  const draft = {
    ...emptyDraft("forward_auth"),
    name: "tinyauth",
    address: " https://auth.example.com/api/auth/traefik ",
    responseHeaders: "Remote-User\nRemote-Email",
  }
  const config = configFrom(draft)
  assert.deepEqual(config, {
    type: "forward_auth",
    address: "https://auth.example.com/api/auth/traefik",
    auth_response_headers: ["Remote-User", "Remote-Email"],
    auth_request_headers: [],
  })
  const back = draftFrom("tinyauth", "", config)
  assert.equal(back.address, "https://auth.example.com/api/auth/traefik")
  assert.equal(back.responseHeaders, "Remote-User\nRemote-Email")
  assert.equal(summary(config), "Asks auth.example.com · passes 2 headers on")
})

test("every kind sends typed fields only", () => {
  const allow = configFrom({ ...emptyDraft("ip_allow_list"), sourceRange: "203.0.113.0/24" })
  assert.deepEqual(allow, { type: "ip_allow_list", source_range: ["203.0.113.0/24"] })
  assert.equal(summary(allow), "1 allowed range")
  assert.deepEqual(configFrom({ ...emptyDraft("rate_limit"), average: 5, burst: 10 }), { type: "rate_limit", average: 5, burst: 10 })
  assert.deepEqual(configFrom({ ...emptyDraft("basic_auth") }), { type: "basic_auth" })
  assert.equal(summary({ type: "basic_auth", users: ["ops", "dev"] }), "2 users")
  const headers = configFrom({ ...emptyDraft("headers"), request: "X-A: 1", response: "X-Frame-Options: DENY" })
  assert.equal(summary(headers), "2 headers")
  const redirect = configFrom({ ...emptyDraft("redirect_regex"), regex: "^https://old/(.*)", replacement: "https://new/${1}" })
  assert.equal(redirect.permanent, true)
  assert.equal(kindLabel("ip_allow_list"), "Allowed IP addresses")
  assert.equal(summary({ type: "rate_limit", average: 5, burst: 10 }), "5 requests per second per visitor, short bursts up to 10")
})

test("middlewares are reordered without losing any", () => {
  assert.deepEqual(move(["a", "b", "c"], 2, -1), ["a", "c", "b"])
  assert.deepEqual(move(["a", "b", "c"], 0, 1), ["b", "a", "c"])
  assert.deepEqual(move(["a", "b"], 0, -1), ["a", "b"])
  assert.deepEqual(move(["a", "b"], 5, 1), ["a", "b"])
})

test("backend and DNS copy", () => {
  assert.equal(upstreamLabel("http", false), null)
  assert.equal(upstreamLabel("https", false), "HTTPS to the app")
  assert.equal(upstreamLabel("https", true), "HTTPS to the app (certificate not checked)")
  assert.match(dnsInstruction("prod.example.com", true), /CNAME record for the name pointing at prod\.example\.com\. Every Kubeify server then routes it/)
  assert.match(dnsInstruction(null, true), /any Kubeify server/)
  assert.match(dnsInstruction(null, false), /this app’s server/)
})
