import { createFileRoute } from "@tanstack/react-router"
import { ForgotPasswordScreen } from "@/features/auth/recovery-screens"

export const Route = createFileRoute("/_auth/forgot-password")({
  staticData: { title: "Reset your password" },
  component: ForgotPasswordScreen,
})
