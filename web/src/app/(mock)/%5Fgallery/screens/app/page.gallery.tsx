import type { Metadata } from "next"
import { AppMock } from "@/gallery/screens/app"

export const metadata: Metadata = { title: "api · production (mock)" }

export default function MockPage() {
  return <AppMock />
}
