import type { Metadata } from "next"
import { InstanceOverviewScreen } from "@/features/settings/instance-overview-screen"

export const metadata: Metadata = { title: "Instance" }

export default function Page() {
  return <InstanceOverviewScreen />
}
