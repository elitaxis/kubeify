import { createFileRoute } from "@tanstack/react-router"
import { ResetPasswordScreen } from "@/features/auth/recovery-screens"

export const Route = createFileRoute("/_auth/reset-password")({
  staticData: { title: "Choose a new password" },
  component: ResetPasswordScreen,
})
