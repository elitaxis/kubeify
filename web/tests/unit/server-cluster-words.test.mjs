// Plain-language mappings of the servers and clusters screens (`pnpm test:unit`).
import assert from "node:assert/strict"
import { test } from "node:test"
import { eventText, nodeStatusText, operationName } from "../../src/features/clusters/model.ts"
import { joinReason } from "../../src/features/servers/model.ts"
import { planNote } from "../../src/features/servers/updates-model.ts"

test("node conditions read in everyday words", () => {
  assert.equal(nodeStatusText("Ready"), "Ready")
  assert.equal(nodeStatusText("Not ready, Memory pressure"), "Not ready, low on memory")
  assert.equal(nodeStatusText("Ready, Disk pressure, cordoned"), "Ready, low on disk space, new apps paused")
  assert.equal(nodeStatusText("Something new"), "Something new")
})

test("cluster events name the operation in words, whatever the API calls it", () => {
  assert.equal(eventText("Provisioning finished"), "Setup finished")
  assert.equal(eventText("provision finished"), "Setup finished")
  assert.equal(eventText("Upgrade failed: node cp-1 is not ready"), "Upgrade failed: node cp-1 is not ready")
  assert.equal(eventText("Draining a node cancelled"), "Moving apps off a server was cancelled")
  assert.equal(eventText("Moving apps off a server cancelled"), "Moving apps off a server was cancelled")
  assert.equal(eventText("Adding servers finished"), "Servers added")
  assert.equal(eventText("longhorn is installed"), "Longhorn is installed")
  assert.equal(operationName({ kind: "some_new_kind" }), "Some new kind")
})

test("update plan notes are said once, in plain words", () => {
  assert.equal(planNote("Planned outage: 2 resource(s) stop before the reboot (apps first, databases last) and start after it (databases first)."), null)
  assert.equal(planNote("Planned outage during the restart. Resources that will stop: 2. Apps stop first and databases last. Databases start again before apps."), null)
  assert.match(planNote("This server's agent is older than the control plane: it does not check what the update pulls in."), /Kubeify agent on this server is older/)
  assert.match(planNote("Upgrades v1.35: control-plane nodes first, one node at a time; each node is drained"), /one server at a time, managers first/)
  assert.equal(planNote("Something the API added later."), "Something the API added later.")
})

test("the join address says why in plain words", () => {
  assert.equal(joinReason({ join_address_source: "panel_domain", join_address_reason: "the panel's domain localhost" }), "Your dashboard address.")
  assert.match(joinReason({ join_address_source: "public_address", join_address_reason: "x" }), /public address/)
})
