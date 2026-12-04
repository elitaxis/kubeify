import type { Metadata } from "next"
import { BackupScreen } from "@/features/backups/backup-detail"

export const metadata: Metadata = { title: "Backup" }

export default async function Page({ params }: PageProps<"/backups/[backupId]">) {
  const { backupId } = await params
  return <BackupScreen id={backupId} />
}
