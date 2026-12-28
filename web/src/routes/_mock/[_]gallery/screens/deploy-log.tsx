import { createFileRoute } from "@tanstack/react-router"
import { DeployLogMock } from "@/gallery/screens/deploy-log"

export const Route = createFileRoute("/_mock/_gallery/screens/deploy-log")({
  staticData: { title: "Deploy #1483 (mock)" },
  component: DeployLogMock,
})
