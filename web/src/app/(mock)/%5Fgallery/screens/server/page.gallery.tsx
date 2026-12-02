import type { Metadata } from "next"
import { ServerMock } from "@/gallery/screens/server"

export const metadata: Metadata = { title: "fra-1 (mock)" }

export default function MockPage() {
  return <ServerMock />
}
