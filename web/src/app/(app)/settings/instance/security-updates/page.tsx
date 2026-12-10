import type { Metadata } from "next"
import { SecurityUpdatesScreen } from "@/features/instance/security-updates-screen"

export const metadata: Metadata = { title: "Security updates" }

export default function Page() {
  return <SecurityUpdatesScreen />
}
