import type { Metadata } from "next"
import { ResourceSample } from "@/gallery/screens/resource-sample"

export const metadata: Metadata = { title: "api (sample data)" }

export default function SamplePage() {
  return <ResourceSample />
}
