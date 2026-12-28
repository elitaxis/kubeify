import { createFileRoute } from "@tanstack/react-router"
import { DeploymentSample } from "@/gallery/screens/resource-sample"

export const Route = createFileRoute("/_mock/_gallery/screens/deployment-sample")({
  staticData: { title: "Deploy #1483 (sample data)" },
  component: DeploymentSample,
})
