import type { Metadata } from "next"
import { ServerMock } from "@/gallery/screens/server"

export const metadata: Metadata = { title: "Server Overview (Mock)" }

export default function MockPage() {
  return <ServerMock />
}
