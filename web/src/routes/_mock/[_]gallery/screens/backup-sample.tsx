import { createFileRoute } from "@tanstack/react-router"
import { BackupDetailSample } from "@/gallery/screens/backups"

export const Route = createFileRoute("/_mock/_gallery/screens/backup-sample")({
  staticData: { title: "Backup (sample data)" },
  component: BackupDetailSample,
})
