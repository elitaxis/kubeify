import { createFileRoute } from "@tanstack/react-router"
import { LoginScreen } from "@/features/auth/login-screen"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_auth/login/")({
  staticData: { title: "Sign in" },
  validateSearch: searchParams("return_to", "error"),
  component: LoginScreen,
})
