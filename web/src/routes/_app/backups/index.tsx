import { createFileRoute } from "@tanstack/react-router"
import { BackupsOverviewScreen } from "@/features/backups/overview"

export const Route = createFileRoute("/_app/backups/")({
  staticData: { title: "Backups" },
  component: BackupsOverviewScreen,
})
