import type { Metadata } from "next"
import { SelfBackupSample } from "@/gallery/screens/backups"

export const metadata: Metadata = { title: "Kubeify backups (sample data)" }

export default function SamplePage() {
  return <SelfBackupSample />
}
