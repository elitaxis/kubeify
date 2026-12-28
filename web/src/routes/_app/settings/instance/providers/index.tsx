import { createFileRoute } from "@tanstack/react-router"
import { ProvidersScreen } from "@/features/instance/providers-screen"

export const Route = createFileRoute("/_app/settings/instance/providers/")({
  staticData: { title: "Sign-in providers" },
  component: ProvidersScreen,
})
