import { createFileRoute } from "@tanstack/react-router"
import { DestinationsScreen } from "@/features/backups/destinations"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/backups/destinations")({
  staticData: { title: "Backup destinations" },
  validateSearch: searchParams("new"),
  component: DestinationsScreen,
})
