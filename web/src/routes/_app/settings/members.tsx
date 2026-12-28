import { createFileRoute } from "@tanstack/react-router"
import { MembersScreen } from "@/features/settings/members-screen"

export const Route = createFileRoute("/_app/settings/members")({
  staticData: { title: "Members" },
  component: MembersScreen,
})
