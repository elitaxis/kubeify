import type { Tone } from "@/components/ui/status"
import type { Policy } from "./model"

type Summary = NonNullable<Policy["last_backup"]>

// Each schedule carries its newest backup. A resource whose backups aren't among the recent ones loaded for the
// overview still has its status there: the newest of its schedules' last backups.
export function newestPolicyBackup(policies: readonly Pick<Policy, "last_backup">[]): Summary | null {
  let newest: Summary | null = null
  for (const policy of policies) {
    const backup = policy.last_backup
    if (backup && (!newest || backup.created_at > newest.created_at)) newest = backup
  }
  return newest
}

// The status line for that backup, worded like the one built from the full history. `relative` turns a time into
// "3 hours ago" or "on Dec 3, 2026".
export function summaryLine(backup: Summary, relative: (value: string) => string): { tone: Tone; label: string } {
  switch (backup.status) {
    case "queued":
    case "running":
      return { tone: "progress", label: "Backing up now" }
    case "failed":
      return { tone: "danger", label: `Last backup failed ${relative(backup.created_at)}` }
    case "partial":
      return { tone: "warning", label: `Missing a copy, ${relative(backup.created_at)}` }
    case "succeeded":
      return { tone: "success", label: `Last backup ${relative(backup.finished_at ?? backup.created_at)}` }
    default:
      return { tone: "idle", label: `Last backup was cancelled ${relative(backup.created_at)}` }
  }
}
