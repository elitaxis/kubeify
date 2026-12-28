import { createFileRoute } from "@tanstack/react-router"
import { ProjectMock } from "@/gallery/screens/project"

export const Route = createFileRoute("/_mock/_gallery/screens/project")({
  staticData: { title: "larchwood (mock)" },
  component: ProjectMock,
})
