import type { Metadata } from "next"
import { AppMock } from "@/gallery/screens/app"

export const metadata: Metadata = { title: "App Resource (Mock)" }

export default function MockPage() {
  return <AppMock />
}
