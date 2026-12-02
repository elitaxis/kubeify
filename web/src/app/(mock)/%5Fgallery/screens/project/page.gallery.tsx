import type { Metadata } from "next"
import { ProjectMock } from "@/gallery/screens/project"

export const metadata: Metadata = { title: "larchwood (mock)" }

export default function MockPage() {
  return <ProjectMock />
}
