import { createFileRoute } from "@tanstack/react-router"
import { OverviewScreen } from "@/features/overview/overview-screen"

export const Route = createFileRoute("/_app/overview")({
  staticData: { title: "Overview" },
  component: OverviewScreen,
})
