import { createFileRoute } from "@tanstack/react-router"
import { ResourceBackupsSample } from "@/gallery/screens/backups"

export const Route = createFileRoute("/_mock/_gallery/screens/resource-backups-sample")({
  staticData: { title: "Resource backups (sample data)" },
  component: ResourceBackupsSample,
})
