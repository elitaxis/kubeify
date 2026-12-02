import type { Metadata } from "next"
import { InstanceOrgsScreen } from "@/features/instance/orgs-screen"

export const metadata: Metadata = { title: "Organizations" }

export default function Page() {
  return <InstanceOrgsScreen />
}
