import type { Metadata } from "next"
import { ServerHostSample } from "@/gallery/screens/server-pool"

export const metadata: Metadata = { title: "fra-1 (sample data)" }

export default function SamplePage() {
  return <ServerHostSample />
}
