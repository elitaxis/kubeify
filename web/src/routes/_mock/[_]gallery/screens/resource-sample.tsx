import { createFileRoute } from "@tanstack/react-router"
import { ResourceSample } from "@/gallery/screens/resource-sample"

export const Route = createFileRoute("/_mock/_gallery/screens/resource-sample")({
  staticData: { title: "api (sample data)" },
  component: ResourceSample,
})
