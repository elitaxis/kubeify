import type { Metadata } from "next"
import { OrgRuntimePolicyScreen } from "@/features/deploy-controls/runtime-policy"

export const metadata: Metadata = { title: "Runtime policy" }

export default function Page() {
  return <OrgRuntimePolicyScreen />
}
