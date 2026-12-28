import { createFileRoute } from "@tanstack/react-router"
import { ServerMock } from "@/gallery/screens/server"

export const Route = createFileRoute("/_mock/_gallery/screens/server")({
  staticData: { title: "fra-1 (mock)" },
  component: ServerMock,
})
