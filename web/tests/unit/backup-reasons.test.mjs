// Why a backup failed, as the backup list says it (`pnpm test:unit`).
import assert from "node:assert/strict"
import { test } from "node:test"
import { failureReason } from "../../src/features/backups/failure-reason.ts"

const id = "0193b3f2-0000-7000-8000-00000000c0de"

test("a destination that refuses the sign-in is not mistaken for the database", () => {
  for (const error of [
    `Kubeify couldn’t reach any backup destination. Details: ${id}: authentication failed: AccessDenied`,
    `Kubeify couldn’t save the backup to any backup destination. Details: ${id}: authentication failed: AccessDenied`,
    "No backup destination is available. Details: The destination was deleted.",
    // Backups that failed before these messages were reworded.
    `no destination is reachable: ${id}: authentication failed: AccessDenied`,
    `${id}: authentication failed: AccessDenied`,
  ]) {
    assert.equal(failureReason(error), "No backup destination could be used", error)
  }
})

test("the database's own errors keep their reason", () => {
  assert.equal(failureReason('pg_dump: error: password authentication failed for user "app"'), "The database refused the password")
  assert.equal(failureReason("This database export is for mysql. The destination runs postgres. Choose a matching database."), undefined)
  assert.equal(failureReason("The backup didn’t finish in time."), undefined)
})
