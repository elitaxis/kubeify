// Unit tests for build capacity and build plans in words (decision n86; `pnpm test:unit`).
import assert from "node:assert/strict"
import { test } from "node:test"
import { autoConcurrency, checkDraft, concurrencyLine, draftFrom, payloadOf, platformsLine, sameDraft, usageLine } from "../../src/features/servers/build-capacity-model.ts"
import { groupLine, sourceLine } from "../../src/features/resources/build-plan-model.ts"

test("automatic concurrency is half the cores, 1 to 8, like the server", () => {
  assert.equal(autoConcurrency(undefined), 1)
  assert.equal(autoConcurrency(0), 1)
  assert.equal(autoConcurrency(2), 1)
  assert.equal(autoConcurrency(4), 2)
  assert.equal(autoConcurrency(8), 4)
  assert.equal(autoConcurrency(16), 8)
  assert.equal(autoConcurrency(128), 8)
})

test("drafts round-trip the API's settings and null means automatic", () => {
  const draft = draftFrom({ concurrency: 3, cpus: 1.5, memory_mb: 4096 })
  assert.deepEqual(draft, { concurrency: 3, cpus: 1.5, memoryMb: 4096 })
  assert.deepEqual(payloadOf(draft), { concurrency: 3, cpus: 1.5, memory_mb: 4096 })
  assert.deepEqual(draftFrom(undefined), { concurrency: null, cpus: null, memoryMb: null })
  assert.ok(sameDraft(draft, { ...draft }))
  assert.ok(!sameDraft(draft, { ...draft, cpus: null }))
})

test("the form refuses what the API would", () => {
  assert.deepEqual(checkDraft({ concurrency: null, cpus: null, memoryMb: null }), {})
  assert.deepEqual(checkDraft({ concurrency: 64, cpus: 0.1, memoryMb: 512 }), {})
  const errors = checkDraft({ concurrency: 0, cpus: 0.05, memoryMb: 100 })
  assert.deepEqual(Object.keys(errors).sort(), ["build/concurrency", "build/cpus", "build/memory_mb"])
  assert.ok(checkDraft({ concurrency: 2.5, cpus: null, memoryMb: null })["build/concurrency"])
  assert.ok(checkDraft({ concurrency: 65, cpus: null, memoryMb: null })["build/concurrency"])
})

test("capacity and platforms read as sentences", () => {
  assert.equal(concurrencyLine({ concurrency: null, effective_concurrency: 2 }, 4), "2 builds at a time, automatic from 4 CPU cores")
  assert.equal(concurrencyLine({ concurrency: null, effective_concurrency: 1 }, null), "1 build at a time, automatic")
  assert.equal(concurrencyLine({ concurrency: 3, effective_concurrency: 3 }, 16), "3 builds at a time")
  assert.equal(platformsLine({ platform: "linux/amd64", emulated_platforms: [] }), "Builds linux/amd64 natively.")
  assert.equal(platformsLine({ platform: "linux/amd64", emulated_platforms: ["linux/arm64", "linux/s390x"] }), "Builds linux/amd64 natively, and linux/arm64, linux/s390x by emulation.")
  assert.equal(platformsLine({ platform: null, emulated_platforms: [] }), "Its architecture is unknown.")
  assert.equal(usageLine({ running: 1, effective_concurrency: 2 }), "1 running of 2")
})

const group = (over) => ({ platforms: ["linux/arm64"], native: true, server_id: "s1", server_name: "build-arm", busy: false, error_code: null, message: null, ...over })

test("build plan groups say where they build, and warn when slow or blocked", () => {
  assert.deepEqual(groupLine(group({})), { platforms: "linux/arm64", where: "natively on build-arm", tone: "neutral" })
  assert.equal(groupLine(group({ busy: true })).tone, "warning")
  assert.match(groupLine(group({ busy: true })).where, /would wait/)
  assert.deepEqual(groupLine(group({ native: false, platforms: ["linux/s390x"] })), { platforms: "linux/s390x", where: "by emulation on build-arm (slower)", tone: "warning" })
  const blocked = groupLine(group({ server_id: null, server_name: null, error_code: "no_builder_for_platform", message: "no build server can build linux/s390x" }))
  assert.deepEqual(blocked, { platforms: "linux/arm64", where: "no build server can build linux/s390x", tone: "danger" })
  assert.equal(groupLine(group({ platforms: [] })).platforms, "Its own platform")
})

test("the plan says where its platforms come from", () => {
  assert.equal(sourceLine({ platforms: ["linux/amd64", "linux/arm64"], source: "build_platforms" }), "Builds linux/amd64, linux/arm64, as set below.")
  assert.equal(sourceLine({ platforms: ["linux/arm64"], source: "deploy_servers" }), "Builds linux/arm64: the platform of the servers it runs on.")
  assert.match(sourceLine({ platforms: [], source: "build_server" }), /build server’s own platform/)
})

test("a server without build settings (an older API, a fixture) still reads", () => {
  assert.equal(concurrencyLine(undefined, 4), "2 builds at a time, automatic from 4 CPU cores")
  assert.equal(concurrencyLine(null, null), "1 build at a time, automatic")
  assert.equal(usageLine(undefined), "Unknown")
  assert.equal(platformsLine(undefined), "Its architecture is unknown.")
  assert.deepEqual(draftFrom(undefined), { concurrency: null, cpus: null, memoryMb: null })
})
