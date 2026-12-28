import { createFileRoute } from "@tanstack/react-router"
import { AccessScreen } from "@/features/instance/access-screen"

export const Route = createFileRoute("/_app/settings/instance/")({
  staticData: { title: "Sign-in and sign-up" },
  component: AccessScreen,
})
