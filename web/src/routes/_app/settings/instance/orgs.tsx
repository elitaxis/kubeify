import { createFileRoute } from "@tanstack/react-router"
import { InstanceOrgsScreen } from "@/features/instance/orgs-screen"

export const Route = createFileRoute("/_app/settings/instance/orgs")({
  staticData: { title: "Organizations" },
  component: InstanceOrgsScreen,
})
