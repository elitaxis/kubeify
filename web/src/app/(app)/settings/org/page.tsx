import type { Metadata } from "next"
import { OrgGeneralScreen } from "@/features/settings/org-general-screen"

export const metadata: Metadata = { title: "Organization" }

export default function Page() {
  return <OrgGeneralScreen />
}
