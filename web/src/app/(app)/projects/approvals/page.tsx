import type { Metadata } from "next"
import { ApprovalsInboxScreen } from "@/features/deploy-controls/requests"

export const metadata: Metadata = { title: "Approvals" }

export default function Page() {
  return <ApprovalsInboxScreen />
}
