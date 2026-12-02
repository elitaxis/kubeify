import type { Metadata } from "next"
import { KitGallery } from "@/gallery/kit"

export const metadata: Metadata = { title: "Design Kit" }

export default function GalleryPage() {
  return <KitGallery />
}
