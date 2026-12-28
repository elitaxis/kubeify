import { createFileRoute } from "@tanstack/react-router"
import { AppMock } from "@/gallery/screens/app"

export const Route = createFileRoute("/_mock/_gallery/screens/app")({
  staticData: { title: "api · production (mock)" },
  component: AppMock,
})
