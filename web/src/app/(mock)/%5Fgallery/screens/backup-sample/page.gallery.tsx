import type { Metadata } from "next"
import { BackupDetailSample } from "@/gallery/screens/backups"

export const metadata: Metadata = { title: "Backup (sample data)" }

export default function SamplePage() {
  return <BackupDetailSample />
}
