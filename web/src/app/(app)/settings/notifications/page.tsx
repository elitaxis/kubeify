import type { Metadata } from "next"
import { OrgNotificationsScreen } from "@/features/notifications/org-screen"

export const metadata: Metadata = { title: "Notifications" }

export default function Page() {
  return <OrgNotificationsScreen />
}
