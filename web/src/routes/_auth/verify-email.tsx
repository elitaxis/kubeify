import { createFileRoute } from "@tanstack/react-router"
import { VerifyEmailScreen } from "@/features/auth/recovery-screens"

export const Route = createFileRoute("/_auth/verify-email")({
  staticData: { title: "Verify your email" },
  component: VerifyEmailScreen,
})
