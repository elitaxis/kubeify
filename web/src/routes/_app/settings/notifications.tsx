import { createFileRoute } from "@tanstack/react-router"
import { OrgNotificationsScreen } from "@/features/notifications/org-screen"

export const Route = createFileRoute("/_app/settings/notifications")({
  staticData: { title: "Notifications" },
  component: OrgNotificationsScreen,
})
