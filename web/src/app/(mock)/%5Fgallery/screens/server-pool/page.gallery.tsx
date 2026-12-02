import type { Metadata } from "next"
import { ServerPoolSample } from "@/gallery/screens/server-pool"

export const metadata: Metadata = { title: "Servers (sample data)" }

export default function SamplePage() {
  return <ServerPoolSample />
}
