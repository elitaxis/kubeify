// Unit tests for a resource's status from its schedules' newest backups (`pnpm test:unit`).
import assert from "node:assert/strict"
import { test } from "node:test"
import { newestPolicyBackup, summaryLine } from "../../src/features/backups/policy-backup.ts"

const backup = (status, created_at, finished_at = null) => ({ id: created_at, status, created_at, finished_at, trigger: "schedule" })
const relative = (value) => `at ${value}`

test("the newest of the schedules' last backups wins; none means never stored", () => {
  assert.equal(newestPolicyBackup([]), null)
  assert.equal(newestPolicyBackup([{ last_backup: null }, {}]), null)
  const older = backup("failed", "2026-12-01T10:00:00Z")
  const newer = backup("succeeded", "2026-12-02T10:00:00Z", "2026-12-02T10:01:00Z")
  assert.equal(newestPolicyBackup([{ last_backup: older }, { last_backup: newer }, { last_backup: null }]), newer)
  assert.equal(newestPolicyBackup([{ last_backup: newer }, { last_backup: older }]), newer)
})

test("each status reads like the line built from the full history", () => {
  assert.deepEqual(summaryLine(backup("succeeded", "2026-12-02T10:00:00Z", "2026-12-02T10:01:00Z"), relative), { tone: "success", label: "Last backup at 2026-12-02T10:01:00Z" })
  assert.deepEqual(summaryLine(backup("failed", "2026-12-02T10:00:00Z"), relative), { tone: "danger", label: "Last backup failed at 2026-12-02T10:00:00Z" })
  assert.deepEqual(summaryLine(backup("partial", "2026-12-02T10:00:00Z"), relative), { tone: "warning", label: "Missing a copy, at 2026-12-02T10:00:00Z" })
  assert.deepEqual(summaryLine(backup("running", "2026-12-02T10:00:00Z"), relative), { tone: "progress", label: "Backing up now" })
  assert.equal(summaryLine(backup("cancelled", "2026-12-02T10:00:00Z"), relative).tone, "idle")
})
