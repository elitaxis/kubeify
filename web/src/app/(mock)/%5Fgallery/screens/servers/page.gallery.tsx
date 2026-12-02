import type { Metadata } from "next"
import { ServersMock } from "@/gallery/screens/servers"

export const metadata: Metadata = { title: "Servers (mock)" }

export default function MockPage() {
  return <ServersMock />
}
