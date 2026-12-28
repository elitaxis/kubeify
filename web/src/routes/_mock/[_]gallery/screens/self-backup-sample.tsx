import { createFileRoute } from "@tanstack/react-router"
import { SelfBackupSample } from "@/gallery/screens/backups"

export const Route = createFileRoute("/_mock/_gallery/screens/self-backup-sample")({
  staticData: { title: "Kubeify backups (sample data)" },
  component: SelfBackupSample,
})
