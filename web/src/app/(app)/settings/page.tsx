import type { Metadata } from "next"
import { SettingsOverviewScreen } from "@/features/settings/overview-screen"

export const metadata: Metadata = { title: "Settings" }

export default function Page() {
  return <SettingsOverviewScreen />
}
