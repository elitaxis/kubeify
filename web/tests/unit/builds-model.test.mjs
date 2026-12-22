// Unit tests for the build insights and build cache screens' pure helpers (`pnpm test:unit`; Node runs the
// TypeScript modules directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { addPage, backendLabel, barWidth, branches, branchName, buildState, formatBytes, formatMs, formatRate, groupSteps, pagesFor, slowest, stepState } from "../../src/features/builds/model.ts"

const step = (over) => ({ component: "", platform: "linux/amd64", name: "[1/2] RUN x", duration_ms: 0, cached: false, state: "done", index: 0, internal: false, saved_ms: null, ...over })

test("durations, rates and sizes", () => {
  assert.equal(formatMs(null), "—")
  assert.equal(formatMs(-1), "—")
  assert.equal(formatMs(Number.NaN), "—")
  assert.equal(formatMs(850), "850ms")
  assert.equal(formatMs(12_400), "12.4s")
  assert.equal(formatMs(185_000), "3m 05s")
  assert.equal(formatMs(3_720_000), "1h 02m")
  assert.equal(formatRate(null), "—")
  assert.equal(formatRate(0), "0%")
  assert.equal(formatRate(0.05), "5.0%")
  assert.equal(formatRate(0.5), "50%")
  assert.equal(formatRate(1.7), "100%")
  assert.equal(formatBytes(0), "—")
  assert.equal(formatBytes(512), "512 B")
  assert.equal(formatBytes(1536), "1.5 KB")
  assert.equal(formatBytes(300 * 1024 * 1024), "300 MB")
})

test("steps group per image and platform in build order", () => {
  const steps = [
    step({ index: 2, name: "[2/2] RUN b", duration_ms: 4000 }),
    step({ index: 0, name: "[internal] load", internal: true, duration_ms: 100 }),
    step({ index: 1, name: "[1/2] RUN a", cached: true, state: "cached", saved_ms: 9000 }),
    step({ index: 0, component: "web", name: "[1/1] RUN w", duration_ms: 50 }),
    step({ index: 0, platform: "linux/arm64", name: "[1/1] RUN arm", duration_ms: 70 }),
  ]
  const groups = groupSteps(steps)
  assert.deepEqual(groups.map((g) => [g.component, g.platform]), [["", "linux/amd64"], ["web", "linux/amd64"], ["", "linux/arm64"]])
  const main = groups[0]
  assert.deepEqual(main.steps.map((s) => s.index), [0, 1, 2])
  assert.equal(main.counted, 2)
  assert.equal(main.cached, 1)
  assert.equal(main.savedMs, 9000)
  assert.equal(main.totalMs, 4100)
  // Cached steps show the time they saved; a tiny step stays visible; nothing shows nothing.
  assert.equal(barWidth(main.steps[1], main), 100)
  assert.ok(Math.abs(barWidth(main.steps[2], main) - (4000 / 9000) * 100) < 1e-9)
  assert.equal(barWidth(step({ duration_ms: 1 }), main), 1.5)
  assert.equal(barWidth(step({ cached: true, saved_ms: null }), main), 0)
  assert.deepEqual(groupSteps([]), [])
})

test("slowest steps skip cached, internal and failed ones", () => {
  const steps = [
    step({ index: 0, duration_ms: 10 }),
    step({ index: 1, duration_ms: 500, internal: true }),
    step({ index: 2, duration_ms: 900, state: "error" }),
    step({ index: 3, duration_ms: 300 }),
    step({ index: 4, cached: true, state: "cached", duration_ms: 0 }),
    step({ index: 5, duration_ms: 300 }),
  ]
  assert.deepEqual(slowest(steps).map((s) => s.index), [3, 5, 0])
  assert.deepEqual(slowest([]), [])
})

test("labels", () => {
  assert.equal(stepState(step({ state: "cached" })).label, "Cached")
  assert.equal(stepState(step({ state: "error" })).tone, "danger")
  assert.equal(stepState(step({ state: "weird" })).label, "Unfinished")
  assert.equal(buildState("running").label, "Building")
  assert.equal(buildState("failed").tone, "danger")
  assert.equal(backendLabel("registry"), "Shared (image registry)")
  assert.equal(backendLabel("none"), "Off")
  assert.equal(branchName("refs/heads/dev"), "dev")
  assert.equal(branchName("main"), "main")
})

test("cache entries group by branch, most recently used first", () => {
  const entries = [
    { branch: "main", size_bytes: 100, last_used_at: "2026-12-18T10:00:00Z" },
    { branch: "dev", size_bytes: 0, last_used_at: "2026-12-19T10:00:00Z" },
    { branch: "main", size_bytes: 50, last_used_at: "2026-12-19T09:00:00Z" },
  ]
  const list = branches(entries)
  assert.deepEqual(list.map((b) => b.branch), ["dev", "main"])
  assert.equal(list[1].sizeBytes, 150)
  assert.equal(list[1].lastUsed, "2026-12-19T09:00:00Z")
  assert.equal(list[0].sizeBytes, 0)
  assert.deepEqual(branches([]), [])
})

test("history pages belong to the query they were loaded for", () => {
  const a = "/orgs/1/builds?days=7"
  const b = "/orgs/2/builds?days=7"
  let more = addPage(null, a, [1, 2], "c1")
  more = addPage(more, a, [3], null)
  assert.deepEqual(pagesFor(more, a), [[1, 2], [3]])
  // Another org or range: none of the old rows.
  assert.deepEqual(pagesFor(more, b), [])
  // A page for the new query starts over.
  assert.deepEqual(addPage(more, b, [9], "c9"), { key: b, pages: [[9]], next: "c9" })
  assert.deepEqual(pagesFor(null, a), [])
})
