import { createFileRoute } from "@tanstack/react-router"
import { BackupsOverviewSample } from "@/gallery/screens/backups"

export const Route = createFileRoute("/_mock/_gallery/screens/backups-sample")({
  staticData: { title: "Backups (sample data)" },
  component: BackupsOverviewSample,
})
