import { createFileRoute } from "@tanstack/react-router"
import { OperationsScreen } from "@/features/operations/settings-screens"

export const Route = createFileRoute("/_app/settings/instance/operations")({
  staticData: { title: "Terminals and logs" },
  component: OperationsScreen,
})
