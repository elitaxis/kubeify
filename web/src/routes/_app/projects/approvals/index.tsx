import { createFileRoute } from "@tanstack/react-router"
import { ApprovalsInboxScreen } from "@/features/deploy-controls/requests"

export const Route = createFileRoute("/_app/projects/approvals/")({
  staticData: { title: "Approvals" },
  component: ApprovalsInboxScreen,
})
