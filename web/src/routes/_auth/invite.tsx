import { createFileRoute } from "@tanstack/react-router"
import { InviteScreen } from "@/features/auth/recovery-screens"

export const Route = createFileRoute("/_auth/invite")({
  staticData: { title: "Invite" },
  component: InviteScreen,
})
