import { createFileRoute } from "@tanstack/react-router"
import { KitGallery } from "@/gallery/kit"

export const Route = createFileRoute("/_kit/_gallery")({
  staticData: { title: "Design kit" },
  component: KitGallery,
})
