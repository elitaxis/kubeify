import { createFileRoute } from "@tanstack/react-router"
import { SignupScreen } from "@/features/auth/recovery-screens"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_auth/signup")({
  staticData: { title: "Create your account" },
  validateSearch: searchParams("invite"),
  component: SignupScreen,
})
