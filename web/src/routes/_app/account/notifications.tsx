import { createFileRoute } from "@tanstack/react-router"
import { PersonalNotificationsScreen } from "@/features/notifications/personal-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/account/notifications")({
  staticData: { title: "Notifications" },
  loader: (args) => load(args, "/me/notifications", "/notifications/catalog"),
  component: PersonalNotificationsScreen,
})
