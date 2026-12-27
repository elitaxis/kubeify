// Unit tests for the sign-in return path (`pnpm test:unit`; Node runs the TypeScript module directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { DEFAULT_ROUTE, providerReturnTo, safeReturnTo } from "../../src/lib/return-to.ts"

const origin = "https://kubeify.example"
const check = (value) => safeReturnTo(value, origin)

test("same-origin paths are kept, normalised", () => {
  assert.equal(check("/projects/abc"), "/projects/abc")
  assert.equal(check("/projects/abc?tab=logs#l12"), "/projects/abc?tab=logs#l12")
  assert.equal(check("/a/../servers"), "/servers")
  assert.equal(check("/%2F%2Fevil.example"), "/%2F%2Fevil.example")
})

test("missing and relative values fall back", () => {
  for (const value of [null, undefined, "", "projects", "https://evil.example/", "javascript:alert(1)"]) assert.equal(check(value), DEFAULT_ROUTE, String(value))
})

test("protocol-relative and backslash tricks are refused", () => {
  for (const value of ["//evil.example", "/\\evil.example", "/\\/evil.example", "/.//evil.example", "/..//evil.example", "/%5Cevil.example/../.."]) {
    const got = check(value)
    assert.ok(!got.startsWith("//"), `${value} -> ${got}`)
    assert.equal(new URL(got, origin).origin, origin, `${value} -> ${got}`)
  }
  assert.equal(check("/\\evil.example"), DEFAULT_ROUTE)
  assert.equal(check("/.//evil.example"), DEFAULT_ROUTE)
})

test("control characters are refused (browsers strip tab and newline)", () => {
  // /login?return_to=/%09/evil.example decodes to "/\t/evil.example".
  for (const value of ["/\t/evil.example", "/\n/evil.example", "/\r/evil.example", "/\u0000/x", "/\u007f/x", "/projects\t"]) assert.equal(check(value), DEFAULT_ROUTE, JSON.stringify(value))
})

test("sign-in pages are not return targets", () => {
  for (const value of ["/login", "/login?return_to=/x", "/setup", "/signup/abc", "/./login"]) assert.equal(check(value), DEFAULT_ROUTE, value)
})

test("an app's whole request survives the trip through sign-in", () => {
  const request = new URLSearchParams({
    client_id: "https://app.example/client.json?v=1&x=2",
    redirect_uri: "http://localhost:4312/callback?from=a b",
    response_type: "code",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    scope: "org:read deploy:create",
    state: "a+b/c==&d#e'f\"g%2F",
    resource: "https://kubeify.example/api/mcp",
  })
  const path = `/oauth/authorize?${request}`
  // /login?return_to=…, then /login/mfa?return_to=… with what the first page read, then back.
  const once = (value) => new URLSearchParams(`return_to=${encodeURIComponent(value)}`).get("return_to")
  const back = check(once(check(once(path))))
  const url = new URL(back, origin)
  assert.equal(url.pathname, "/oauth/authorize")
  assert.deepEqual([...url.searchParams], [...request])
})

test("a path too long for a provider sign-in keeps its page", () => {
  assert.equal(providerReturnTo("/projects/abc?tab=logs"), "/projects/abc?tab=logs")
  const usual = `/oauth/authorize?client_id=${"x".repeat(900)}`
  assert.equal(providerReturnTo(usual), usual)
  assert.equal(providerReturnTo(`/oauth/authorize?client_id=${"x".repeat(4096)}`), "/oauth/authorize")
  assert.equal(providerReturnTo(`/${"x".repeat(4096)}`), DEFAULT_ROUTE)
})
