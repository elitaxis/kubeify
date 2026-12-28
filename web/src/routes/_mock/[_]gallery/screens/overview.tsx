import { createFileRoute } from "@tanstack/react-router"
import { OverviewSample } from "@/gallery/screens/overview"

export const Route = createFileRoute("/_mock/_gallery/screens/overview")({
  staticData: { title: "Overview (sample)" },
  component: OverviewSample,
})
