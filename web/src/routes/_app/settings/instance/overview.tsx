import { createFileRoute } from "@tanstack/react-router"
import { InstanceOverviewScreen } from "@/features/settings/instance-overview-screen"

export const Route = createFileRoute("/_app/settings/instance/overview")({
  staticData: { title: "Overview" },
  component: InstanceOverviewScreen,
})
