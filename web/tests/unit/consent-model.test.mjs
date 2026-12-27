// Unit tests for the consent page's pure helpers (`pnpm test:unit`; Node runs the TypeScript module directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { granted, isLocalApp, missingProjects, oauthRequest, offerFor, safeRedirect, startingAccess, viewOnly } from "../../src/features/auth/consent-model.ts"

const levels = { project: "project", env: "resource", deploy: "resource", volume: "resource", resource: "resource" }
const permission = (name, owner_only = false) => ({ name, description: name, level: levels[name.split(":")[0]] ?? "org", owner_only })
const catalog = {
  permissions: [
    permission("org:read"),
    permission("org:delete", true),
    permission("audit:read"),
    permission("project:read"),
    permission("env:read"),
    permission("env:read_secret"),
    permission("deploy:create"),
    permission("volume:read"),
    permission("server:manage"),
  ],
  instance_permissions: [
    { name: "instance:servers", description: "Servers" },
    { name: "instance:keys", description: "Keys" },
  ],
}
const mine = {
  held_anywhere: ["org:read", "org:delete", "audit:read", "project:read", "env:read", "env:read_secret", "deploy:create", "volume:read"],
  instance_permissions: ["instance:servers", "instance:keys"],
}
const names = (list) => list.map((item) => item.name)
const nothingAsked = { requested_permissions: [], requested_instance_permissions: [] }

test("only held permissions are offered, never owner-only ones", () => {
  const offer = offerFor(catalog, mine, true)
  assert.deepEqual(names(offer.permissions), ["org:read", "audit:read", "project:read", "env:read", "env:read_secret", "deploy:create", "volume:read"])
  assert.deepEqual(names(offer.instance), ["instance:servers", "instance:keys"])
})

test("permissions for all of Kubeify are for its admins only", () => {
  assert.deepEqual(offerFor(catalog, mine, false).instance, [])
})

test("view only leaves out everything that can show secrets", () => {
  assert.deepEqual(viewOnly(offerFor(catalog, mine, true)), ["org:read", "project:read", "env:read"])
})

test("without a known request it starts at view only", () => {
  const offer = offerFor(catalog, mine, true)
  const start = startingAccess(offer, nothingAsked)
  assert.equal(start.access, "view")
  assert.deepEqual([...start.selected], ["org:read", "project:read", "env:read"])
  assert.equal(start.offered, 0)
  // Asked only for what the person can't give: the same.
  assert.equal(startingAccess(offer, { requested_permissions: ["server:manage", "org:delete"], requested_instance_permissions: [] }).access, "view")
})

test("requested permissions are preselected, limited to what the person holds", () => {
  const start = startingAccess(offerFor(catalog, mine, false), { requested_permissions: ["deploy:create", "server:manage", "org:delete"], requested_instance_permissions: ["instance:keys"] })
  assert.equal(start.access, "choose")
  assert.deepEqual([...start.selected], ["deploy:create", "project:read"])
  assert.equal(start.offered, 1)
  assert.deepEqual(start.heldBack, [])
})

test("what an app needs to find its projects is ticked too, and missed when it's gone", () => {
  const withResources = { ...catalog, permissions: [...catalog.permissions, permission("resource:read")] }
  const offer = offerFor(withResources, { ...mine, held_anywhere: [...mine.held_anywhere, "resource:read"] }, false)
  const asking = (...requested_permissions) => startingAccess(offer, { requested_permissions, requested_instance_permissions: [] })
  assert.deepEqual(names(asking("deploy:create").added), ["project:read", "resource:read"])
  assert.deepEqual([...asking("deploy:create").selected], ["deploy:create", "project:read", "resource:read"])
  assert.deepEqual(names(asking("deploy:create", "project:read").added), ["resource:read"])
  assert.deepEqual(asking("project:read").added, [])
  assert.deepEqual(asking("org:read").added, [])

  assert.equal(missingProjects(offer, new Set(["deploy:create"]))?.name, "project:read")
  assert.equal(missingProjects(offer, new Set(["deploy:create", "project:read"])), undefined)
  assert.equal(missingProjects(offer, new Set(["org:read"])), undefined)
  // Nobody can add what the person doesn't hold.
  const without = offerFor(catalog, { held_anywhere: ["deploy:create"], instance_permissions: [] }, false)
  assert.equal(missingProjects(without, new Set(["deploy:create"])), undefined)
  assert.deepEqual(startingAccess(without, { requested_permissions: ["deploy:create"], requested_instance_permissions: [] }).added, [])
})

test("a link can't preselect secrets or permissions for all of Kubeify", () => {
  const start = startingAccess(offerFor(catalog, mine, true), {
    requested_permissions: ["deploy:create", "env:read_secret", "volume:read", "audit:read"],
    requested_instance_permissions: ["instance:keys"],
  })
  assert.equal(start.access, "choose")
  assert.deepEqual([...start.selected], ["deploy:create", "project:read"])
  assert.equal(start.offered, 5)
  assert.deepEqual(names(start.heldBack), ["audit:read", "env:read_secret", "volume:read", "instance:keys"])
  const admin = startingAccess(offerFor(catalog, mine, true), { requested_permissions: [], requested_instance_permissions: ["instance:keys"] })
  assert.equal(admin.access, "choose")
  assert.equal(admin.selected.size, 0)
  assert.deepEqual(names(admin.heldBack), ["instance:keys"])
})

test("with nothing to view it starts at choosing", () => {
  const offer = offerFor(catalog, { held_anywhere: ["deploy:create"], instance_permissions: [] }, false)
  assert.equal(startingAccess(offer, nothingAsked).access, "choose")
})

test("each choice grants exactly what it says", () => {
  const offer = offerFor(catalog, mine, true)
  const none = new Set()
  assert.deepEqual(granted(offer, "view", new Set(["deploy:create"]), new Set(["instance:keys"])), { permissions: ["env:read", "org:read", "project:read"], instance_permissions: [] })
  const all = granted(offer, "all", none, none)
  assert.deepEqual(all.permissions, ["audit:read", "deploy:create", "env:read", "env:read_secret", "org:read", "project:read", "volume:read"])
  assert.deepEqual(all.instance_permissions, [])
  assert.deepEqual(granted(offer, "all", none, new Set(["instance:keys"])).instance_permissions, ["instance:keys"])
  // A name that isn't on offer never gets through.
  assert.deepEqual(granted(offer, "choose", new Set(["deploy:create", "org:delete", "server:manage"]), new Set(["instance:mail"])), { permissions: ["deploy:create"], instance_permissions: [] })
})

test("the request is read from the address as it is", () => {
  const query = new URLSearchParams("client_id=https%3A%2F%2Fapp.example%2Fclient.json&redirect_uri=http%3A%2F%2Flocalhost%3A4312%2Fcb&response_type=code&code_challenge=abc&code_challenge_method=S256&state=a%2Bb%3D&scope=org%3Aread+deploy%3Acreate&extra=1")
  assert.deepEqual(oauthRequest(query), {
    client_id: "https://app.example/client.json",
    redirect_uri: "http://localhost:4312/cb",
    response_type: "code",
    code_challenge: "abc",
    code_challenge_method: "S256",
    state: "a+b=",
    scope: "org:read deploy:create",
  })
  assert.equal(oauthRequest(new URLSearchParams("client_id=x")), null)
  assert.equal(oauthRequest(new URLSearchParams()), null)
})

test("an app on this computer is told apart from a website", () => {
  assert.equal(isLocalApp({ redirect_host: "localhost", redirect_loopback: true }), true)
  assert.equal(isLocalApp({ redirect_host: "cursor:", redirect_loopback: false }), true)
  assert.equal(isLocalApp({ redirect_host: "claude.ai", redirect_loopback: false }), false)
  assert.equal(isLocalApp({ redirect_host: "app.example:8443", redirect_loopback: false }), false)
})

test("addresses that run code or open local content are refused", () => {
  for (const url of ["https://claude.ai/cb?code=1", "http://127.0.0.1:4312/cb?code=1", "http://[::1]:80/cb", "cursor://anysphere.cursor-mcp/cb?code=1", "com.example.app:/cb"]) assert.equal(safeRedirect(url), true, url)
  for (const url of ["javascript:alert(1)", "JavaScript:alert(1)", " javascript:alert(1)", "java\nscript:alert(1)", "data:text/html,x", "vbscript:x", "blob:https://kubeify.example/1", "file:///etc/passwd", "", "/overview", "//evil.example"])
    assert.equal(safeRedirect(url), false, JSON.stringify(url))
})
