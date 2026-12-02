import type { Metadata } from "next"
import { SetupMock } from "@/gallery/screens/auth"

export const metadata: Metadata = { title: "Setup (mock)" }

export default function MockPage() {
  return <SetupMock />
}
