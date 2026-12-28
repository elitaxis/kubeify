import { createFileRoute } from "@tanstack/react-router"
import { NetworkScreen } from "@/features/instance/network-screen"

export const Route = createFileRoute("/_app/settings/instance/network")({
  staticData: { title: "Private network" },
  component: NetworkScreen,
})
