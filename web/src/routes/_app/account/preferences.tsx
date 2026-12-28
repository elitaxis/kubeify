import { createFileRoute } from "@tanstack/react-router"
import { PreferencesScreen } from "@/features/account/preferences-screen"

export const Route = createFileRoute("/_app/account/preferences")({
  staticData: { title: "Preferences" },
  component: PreferencesScreen,
})
