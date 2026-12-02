import type { Metadata } from "next"
import { InstanceAuditScreen } from "@/features/settings/audit-screens"

export const metadata: Metadata = { title: "Instance audit log" }

export default function Page() {
  return <InstanceAuditScreen />
}
