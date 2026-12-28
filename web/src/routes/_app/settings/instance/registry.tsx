import { createFileRoute } from "@tanstack/react-router"
import { InstanceRegistryScreen } from "@/features/operations/settings-screens"

export const Route = createFileRoute("/_app/settings/instance/registry")({
  staticData: { title: "Image registry" },
  component: InstanceRegistryScreen,
})
