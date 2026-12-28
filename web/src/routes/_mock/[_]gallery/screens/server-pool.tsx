import { createFileRoute } from "@tanstack/react-router"
import { ServerPoolSample } from "@/gallery/screens/server-pool"

export const Route = createFileRoute("/_mock/_gallery/screens/server-pool")({
  staticData: { title: "Servers (sample data)" },
  component: ServerPoolSample,
})
