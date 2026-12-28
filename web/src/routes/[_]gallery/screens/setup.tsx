import { createFileRoute } from "@tanstack/react-router"
import { SetupMock } from "@/gallery/screens/auth"

export const Route = createFileRoute("/_gallery/screens/setup")({
  staticData: { title: "Setup (mock)" },
  component: SetupMock,
})
