import type { Metadata } from "next"
import { BackupsOverviewSample } from "@/gallery/screens/backups"

export const metadata: Metadata = { title: "Backups (sample data)" }

export default function SamplePage() {
  return <BackupsOverviewSample />
}
