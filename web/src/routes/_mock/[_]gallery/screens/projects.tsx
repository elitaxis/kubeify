import { createFileRoute } from "@tanstack/react-router"
import { ProjectsMock } from "@/gallery/screens/projects"

export const Route = createFileRoute("/_mock/_gallery/screens/projects")({
  staticData: { title: "Projects (mock)" },
  component: ProjectsMock,
})
