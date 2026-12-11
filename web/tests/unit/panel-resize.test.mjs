import assert from "node:assert/strict"
import test from "node:test"
import { clampPanelWidth, panelBounds, panelGroup, readStoredPanelWidth, writeStoredPanelWidth } from "../../src/features/canvas/panel-resize-model.ts"

test("panel bounds respect kind minimums and leave canvas breathing room", () => {
  const resource = panelBounds("resource", 1384)
  assert.equal(resource.min, 380)
  assert.equal(resource.max, Math.min(1384 - 200, Math.round(1384 * 0.85)))

  const activity = panelBounds("activity", 1384)
  assert.equal(activity.min, 320)
  assert.equal(activity.max, resource.max)

  // On very narrow desktop widths, max never drops below min.
  const narrow = panelBounds("resource", 450)
  assert.equal(narrow.min, 380)
  assert.equal(narrow.max, 380)
})

test("clampPanelWidth clamps to integer bounds and handles non-finite input", () => {
  assert.equal(clampPanelWidth(200, 380, 1000), 380)
  assert.equal(clampPanelWidth(1400, 380, 1000), 1000)
  assert.equal(clampPanelWidth(512.7, 380, 1000), 513)
  assert.equal(clampPanelWidth(Number.NaN, 380, 1000), 380)
})

test("resource and add panels share one width group, separate from activity", () => {
  assert.equal(panelGroup("resource"), "detail")
  assert.equal(panelGroup("add"), "detail")
  assert.equal(panelGroup("activity"), "activity")
})

test("stored panel width round-trips per group and tolerates broken storage", () => {
  const map = new Map()
  const storage = {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => map.set(key, value),
    removeItem: (key) => map.delete(key),
  }
  assert.equal(readStoredPanelWidth("resource", storage), null)
  writeStoredPanelWidth("resource", 720, storage)
  assert.equal(readStoredPanelWidth("resource", storage), 720)
  assert.equal(readStoredPanelWidth("add", storage), 720)
  assert.equal(readStoredPanelWidth("activity", storage), null)

  writeStoredPanelWidth("activity", 460, storage)
  assert.equal(readStoredPanelWidth("activity", storage), 460)
  assert.equal(readStoredPanelWidth("resource", storage), 720)

  // Resetting removes only that group; resetting both clears the key.
  writeStoredPanelWidth("resource", null, storage)
  assert.equal(readStoredPanelWidth("resource", storage), null)
  assert.equal(readStoredPanelWidth("activity", storage), 460)
  writeStoredPanelWidth("activity", null, storage)
  assert.equal(map.size, 0)

  // Failing storage never throws.
  const broken = {
    getItem: () => {
      throw new Error("blocked")
    },
    setItem: () => {
      throw new Error("quota")
    },
    removeItem: () => {
      throw new Error("blocked")
    },
  }
  assert.equal(readStoredPanelWidth("resource", broken), null)
  assert.doesNotThrow(() => writeStoredPanelWidth("resource", 640, broken))
})
