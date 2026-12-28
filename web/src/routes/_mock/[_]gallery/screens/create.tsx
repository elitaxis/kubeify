import { createFileRoute } from "@tanstack/react-router"
import { CanvasMock } from "@/gallery/screens/canvas"

export const Route = createFileRoute("/_mock/_gallery/screens/create")({
  staticData: { title: "Add a resource (mock)" },
  component: Page,
})

function Page() {
  return <CanvasMock initialAdd />
}
