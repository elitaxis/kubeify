import type { Metadata } from "next"
import { SetupMock } from "@/gallery/screens/auth"

export const metadata: Metadata = { title: "First-Run Setup (Mock)" }

export default function MockPage() {
  return <SetupMock />
}
