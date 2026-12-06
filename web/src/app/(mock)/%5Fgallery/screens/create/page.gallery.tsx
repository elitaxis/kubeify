import type { Metadata } from "next"
import { CanvasMock } from "@/gallery/screens/canvas"

export const metadata: Metadata = { title: "Add a resource (mock)" }

// The canvas with the add panel open: the ranked list, a detected repository, and Resume after a failed step.
export default function MockPage() {
  return <CanvasMock initialAdd />
}
