import type { Metadata } from "next"
import { ProjectsMock } from "@/gallery/screens/projects"

export const metadata: Metadata = { title: "Projects (mock)" }

export default function MockPage() {
  return <ProjectsMock />
}
