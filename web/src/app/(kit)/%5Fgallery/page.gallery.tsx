import type { Metadata } from "next"
import { KitGallery } from "@/gallery/kit"

export const metadata: Metadata = { title: "Design kit" }

export default function GalleryPage() {
  return <KitGallery />
}
