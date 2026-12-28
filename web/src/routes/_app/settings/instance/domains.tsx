import { createFileRoute } from "@tanstack/react-router"
import { RoutingScreen } from "@/features/instance/routing-screen"

export const Route = createFileRoute("/_app/settings/instance/domains")({
  staticData: { title: "Addresses" },
  component: RoutingScreen,
})
