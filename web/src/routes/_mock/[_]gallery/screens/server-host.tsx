import { createFileRoute } from "@tanstack/react-router"
import { ServerHostSample } from "@/gallery/screens/server-pool"

export const Route = createFileRoute("/_mock/_gallery/screens/server-host")({
  staticData: { title: "fra-1 (sample data)" },
  component: ServerHostSample,
})
