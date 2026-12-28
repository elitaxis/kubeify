import { createFileRoute } from "@tanstack/react-router"
import { MailScreen } from "@/features/instance/mail-screen"

export const Route = createFileRoute("/_app/settings/instance/mail")({
  staticData: { title: "Email" },
  component: MailScreen,
})
