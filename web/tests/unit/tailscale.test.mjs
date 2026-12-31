// Unit tests for Tailscale-only names (`pnpm test:unit`; Node runs the TypeScript modules directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { exposure, shownDomain } from "../../src/features/resources/exposure.ts"
import { accessState, blockerLabel, blockerPlace, mayStillBePublic, projectSwitchNames, tailnetRecords, tailscaleInstruction, tailscaleProblem, tailscaleRefusal, tailscaleStateProblem, unreachable } from "../../src/features/resources/tailscale.ts"

const domain = (hostname, access, over = {}) => ({ id: hostname, hostname, kind: "custom", path_prefix: "/", url: `https://${hostname}/`, cloudflare: [], access, effective_access: access, access_problem: null, ...over })
const app = (over = {}) => ({ spec: { ports: [{ container_port: 80 }] }, ports: [], ...over })

test("a Tailscale-only name is its own kind, and anything public wins over it", () => {
  const ops = domain("ops.example.com", "tailscale")
  const site = domain("example.com", "public")
  assert.equal(exposure(app(), { domains: [ops] }).kind, "tailscale-domain")
  assert.equal(exposure(app(), { domains: [ops, site] }).domain.hostname, "example.com")
  assert.equal(exposure(app(), { domains: [ops, site] }).kind, "public-domain")
  assert.equal(exposure(app({ ports: [{ host_port: 8080 }] }), { domains: [ops] }).kind, "public-port")
  assert.equal(exposure(app({ exposure: { kind: "tailscale-domain", domain: ops, ports: [], services: [] } })).kind, "tailscale-domain")
  // A control plane older than the page says nothing about access.
  assert.equal(exposure(app(), { domains: [{ ...site, effective_access: undefined }] }).kind, "public-domain")
})

test("a Tailscale-only name never stands in for a public one that doesn't answer yet", () => {
  const conflict = domain("example.com", "public", { cloudflare: [{ hostname: "example.com", state: "conflict", records: [], proxied_live: false }] })
  const ops = domain("ops.example.com", "tailscale")
  const shown = shownDomain(conflict, { domains: [conflict, ops] })
  assert.equal(shown.domain.hostname, "example.com")
  assert.equal(shown.answers, false)
})

test("each problem names the server and what to run; unknown ones keep the API's words", () => {
  assert.deepEqual(tailscaleProblem({ code: "tailscale_logged_out", message: "" }, "web-1"), { problem: "Tailscale isn’t running on web-1.", before: "Run", command: "tailscale up", after: " there." })
  for (const code of ["tailscale_not_installed", "tailscale_too_old", "tailscale_conflict", "agent_too_old", "server_unknown"]) assert.match(tailscaleProblem({ code, message: "x" }, "web-1").problem, /web-1/)
  assert.equal(tailscaleProblem({ code: "new_reason", message: "Something new." }).problem, "Something new.")
  assert.equal(tailscaleStateProblem({ state: "ready" }, "web-1"), null)
  assert.match(tailscaleStateProblem(undefined, "web-1").problem, /can’t tell yet/)
})

test("the setup line and the records follow the server's addresses", () => {
  assert.deepEqual(tailnetRecords(["100.101.102.103", "fd7a:115c:a1e0::1"]).map((r) => r.type), ["A", "AAAA"])
  assert.match(tailscaleInstruction({ addresses: ["100.101.102.103"] }, "web-1"), /web-1’s Tailscale addresses, below/)
  assert.match(tailscaleInstruction({ addresses: [] }, "web-1"), /show here once/)
})

test("names that can't be reached are grouped by reason, each once", () => {
  const problem = { code: "tailscale_logged_out", message: "" }
  assert.deepEqual(unreachable([domain("a.example", "tailscale", { access_problem: problem }), domain("a.example", "tailscale", { access_problem: problem }), domain("b.example", "tailscale", { access_problem: problem }), domain("c.example", "public")]), [{ ...problem, hostnames: ["a.example", "b.example"] }])
})

test("instant addresses and Kubernetes can't be Tailscale only", () => {
  assert.match(tailscaleRefusal({ hostname: "web.203-0-113-7.sslip.io", kind: "generated" }, false), /always public/)
  // A person's own may lead to the server's Tailscale address.
  assert.equal(tailscaleRefusal({ hostname: "web.100-101-102-103.sslip.io", kind: "custom" }, false), null)
  assert.match(tailscaleRefusal(null, true), /Kubernetes/)
  assert.equal(tailscaleRefusal(null, false), null)
})

test("turning a project's switch off makes public only the names that aren't Tailscale only themselves", () => {
  const names = [
    domain("b.example", "public", { effective_access: "tailscale" }),
    domain("a.example", "public", { effective_access: "tailscale" }),
    domain("a.example", "public", { effective_access: "tailscale" }),
    domain("ops.example", "tailscale"),
  ]
  assert.deepEqual(projectSwitchNames(names), { publicNow: [], becomePublic: ["a.example", "b.example"], kept: ["ops.example"] })
  assert.deepEqual(projectSwitchNames([domain("a.example", "public"), domain("ops.example", "tailscale")]).publicNow, ["a.example"])
})

test("a blocker says what it is and leads to where it is turned off", () => {
  assert.equal(blockerLabel({ kind: "port", detail: "It publishes port 8080/tcp on the server." }), "It publishes port 8080/tcp on the server.")
  assert.equal(blockerLabel({ kind: "port", detail: "" }), "Publishes a port on the server")
  assert.equal(blockerLabel({ kind: "something_new", detail: "A new way in." }), "A new way in.")
  assert.deepEqual(blockerPlace("database"), { hash: "public-access-title" })
  assert.deepEqual(blockerPlace("something_new"), {})
})

test("a name that may still be public comes first and is worded apart from one nobody can open", () => {
  const pending = { code: "not_applied", message: "web-1 hasn’t confirmed the change yet." }
  const groups = unreachable([domain("a.example", "tailscale", { access_problem: { code: "tailscale_logged_out", message: "" } }), domain("b.example", "tailscale", { access_problem: pending })])
  assert.deepEqual(groups.map((group) => group.code), ["not_applied", "tailscale_logged_out"])
  assert.deepEqual(accessState(pending), { tone: "danger", label: "May still be open to the internet", mayBePublic: true })
  assert.equal(accessState({ code: "tailscale_logged_out" }).tone, "warning")
  assert.deepEqual(tailscaleProblem(pending, "web-1"), { problem: "This name may still be open to the internet.", before: pending.message })
  assert.equal(mayStillBePublic([domain("a.example", "tailscale", { access_problem: pending })]), true)
  assert.equal(mayStillBePublic([domain("a.example", "tailscale")]), false)
})

test("a conflict keeps the server's own words", () => {
  const message = "Port 8453/tcp is busy. Move the program using it to another port."
  assert.equal(tailscaleStateProblem({ state: "conflict", message }, "web-1").before, message)
  assert.match(tailscaleStateProblem({ state: "conflict" }, "web-1").before, /tailscale serve status/)
})
