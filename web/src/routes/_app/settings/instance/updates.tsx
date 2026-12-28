import { createFileRoute } from "@tanstack/react-router"
import { UpdatesScreen } from "@/features/instance/updates-screen"

export const Route = createFileRoute("/_app/settings/instance/updates")({
  staticData: { title: "Updates" },
  component: UpdatesScreen,
})
