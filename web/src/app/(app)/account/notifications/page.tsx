import type { Metadata } from "next"
import { PersonalNotificationsScreen } from "@/features/notifications/personal-screen"

export const metadata: Metadata = { title: "Notifications" }

export default function Page() {
  return <PersonalNotificationsScreen />
}
