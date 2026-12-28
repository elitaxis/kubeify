import { createFileRoute } from "@tanstack/react-router"
import { MfaScreen } from "@/features/auth/mfa-screen"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_auth/login/mfa")({
  staticData: { title: "Confirm it’s you" },
  validateSearch: searchParams("return_to"),
  component: MfaScreen,
})
