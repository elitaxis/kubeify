import { createFileRoute } from "@tanstack/react-router"
import { OrgGeneralScreen } from "@/features/settings/org-general-screen"

export const Route = createFileRoute("/_app/settings/org")({
  staticData: { title: "Organization" },
  component: OrgGeneralScreen,
})
