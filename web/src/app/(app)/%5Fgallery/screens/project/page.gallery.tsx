import type { Metadata } from "next"
import { ProjectMock } from "@/gallery/screens/project"

export const metadata: Metadata = { title: "Project Overview (Mock)" }

export default function MockPage() {
  return <ProjectMock />
}
