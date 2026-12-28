import { createFileRoute } from "@tanstack/react-router"
import { OrgRegistryScreen } from "@/features/operations/settings-screens"

export const Route = createFileRoute("/_app/settings/registry")({
  staticData: { title: "Image registry and Git" },
  component: OrgRegistryScreen,
})
