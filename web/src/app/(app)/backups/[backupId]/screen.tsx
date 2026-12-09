"use client"

import { BackupScreen } from "@/features/backups/backup-detail"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { backupId } = useRouteParams("/backups/[backupId]")
  return <BackupScreen key={backupId} id={backupId} />
}
