import type { Metadata } from "next"
import { OverviewSample } from "@/gallery/screens/overview"

export const metadata: Metadata = { title: "Overview (sample)" }

export default function MockPage() {
  return <OverviewSample />
}
