import { createFileRoute } from "@tanstack/react-router"
import { ServersMock } from "@/gallery/screens/servers"

export const Route = createFileRoute("/_mock/_gallery/screens/servers")({
  staticData: { title: "Servers (mock)" },
  component: ServersMock,
})
