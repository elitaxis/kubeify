import type { Metadata } from "next"
import { OrgAuditScreen } from "@/features/settings/audit-screens"

export const metadata: Metadata = { title: "Audit log" }

export default function Page() {
  return <OrgAuditScreen />
}
