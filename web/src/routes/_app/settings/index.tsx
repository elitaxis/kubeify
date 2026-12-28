import { createFileRoute } from "@tanstack/react-router"
import { SettingsOverviewScreen } from "@/features/settings/overview-screen"

export const Route = createFileRoute("/_app/settings/")({
  staticData: { title: "Settings" },
  component: SettingsOverviewScreen,
})
