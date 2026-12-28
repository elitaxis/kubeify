import { createFileRoute } from "@tanstack/react-router"
import { SetupScreen } from "@/features/auth/setup-screen"

export const Route = createFileRoute("/_auth/setup")({
  staticData: { title: "Set up Kubeify" },
  component: SetupScreen,
})
