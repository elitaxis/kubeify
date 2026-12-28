import { createFileRoute } from "@tanstack/react-router"
import { SecurityUpdatesScreen } from "@/features/instance/security-updates-screen"

export const Route = createFileRoute("/_app/settings/instance/security-updates")({
  staticData: { title: "Updates" },
  component: SecurityUpdatesScreen,
})
