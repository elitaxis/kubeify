import type { Metadata } from "next"
import { ResourceBackupsSample } from "@/gallery/screens/backups"

export const metadata: Metadata = { title: "Resource backups (sample data)" }

export default function SamplePage() {
  return <ResourceBackupsSample />
}
