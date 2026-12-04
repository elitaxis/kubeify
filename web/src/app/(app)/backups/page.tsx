import type { Metadata } from "next"
import { BackupsOverviewScreen } from "@/features/backups/overview"

export const metadata: Metadata = { title: "Backups" }

export default function BackupsPage() {
  return <BackupsOverviewScreen />
}
