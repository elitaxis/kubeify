import type { Metadata } from "next"
import { SelfBackupScreen } from "@/features/backups/self-backup"

export const metadata: Metadata = { title: "Kubeify backups" }

export default function Page() {
  return <SelfBackupScreen />
}
