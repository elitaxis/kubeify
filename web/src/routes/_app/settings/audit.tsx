import { createFileRoute } from "@tanstack/react-router"
import { OrgAuditScreen } from "@/features/settings/audit-screens"

export const Route = createFileRoute("/_app/settings/audit")({
  staticData: { title: "Audit log" },
  component: OrgAuditScreen,
})
