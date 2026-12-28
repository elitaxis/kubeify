import { createFileRoute } from "@tanstack/react-router"
import { OrgRuntimePolicyScreen } from "@/features/deploy-controls/runtime-policy"

export const Route = createFileRoute("/_app/settings/runtime-policy")({
  staticData: { title: "Safety rules" },
  component: OrgRuntimePolicyScreen,
})
