import { createFileRoute } from "@tanstack/react-router"
import { InstanceAuditScreen } from "@/features/settings/audit-screens"

export const Route = createFileRoute("/_app/settings/instance/audit")({
  staticData: { title: "Audit log" },
  component: InstanceAuditScreen,
})
