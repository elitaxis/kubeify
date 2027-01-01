import assert from "node:assert/strict"
import { test } from "node:test"
import { imageTag, imageUpdateChange } from "../../src/features/resources/image-tag.ts"

test("unpinning keeps the repository, registry port and any explicit tag", () => {
  const digest = `@sha256:${"a".repeat(64)}`
  assert.deepEqual(imageTag("nginx"), { pinned: false, reference: "nginx:latest", tag: "latest" })
  assert.deepEqual(imageTag(` ghcr.io/team/web${digest} `), { pinned: true, tag: "latest", reference: "ghcr.io/team/web:latest" })
  assert.equal(imageTag(`registry.example:5000/web${digest}`).reference, "registry.example:5000/web:latest")
  assert.equal(imageTag(`registry.example:5000/web:stable${digest}`).reference, "registry.example:5000/web:stable")
  assert.equal(imageTag(`nginx@sha512:${"b".repeat(128)}`).pinned, true)
  // Malformed digests or missing repository/tag are not treated as valid pins.
  for (const malformed of ["repo@", "repo@bad", `repo@sha256:${"a".repeat(63)}`, `repo@sha256:${"A".repeat(64)}`, digest, `repo:${digest}`]) {
    assert.equal(imageTag(malformed).pinned, false, malformed)
  }
})

test("opt in only for mutable tags, preserve an unchanged watch and disable it on pin", () => {
  const pinned = `nginx:latest@sha512:${"a".repeat(128)}`
  assert.equal(imageUpdateChange("nginx", null), undefined)
  assert.deepEqual(imageUpdateChange("nginx:stable", true), { enabled: true })
  assert.equal(imageUpdateChange("nginx:stable", null, true), undefined)
  assert.equal(imageUpdateChange(pinned, true), undefined)
  assert.deepEqual(imageUpdateChange(pinned, null, true), { enabled: false })
  assert.equal(imageUpdateChange(pinned, null, true, false), undefined)
  assert.deepEqual(imageUpdateChange(pinned, false, true, false), { enabled: false })
  assert.deepEqual(imageUpdateChange("nginx", false, true), { enabled: false })
})
