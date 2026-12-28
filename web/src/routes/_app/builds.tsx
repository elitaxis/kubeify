import { createFileRoute } from "@tanstack/react-router"
import { BuildsScreen } from "@/features/builds/builds-screen"

export const Route = createFileRoute("/_app/builds")({
  staticData: { title: "Builds" },
  component: BuildsScreen,
})
