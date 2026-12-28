import { createFileRoute } from "@tanstack/react-router"
import { SecurityScreen } from "@/features/account/security-screen"
import { load } from "@/lib/data"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/account/security")({
  staticData: { title: "Security" },
  validateSearch: searchParams("required", "return_to", "linked", "error"),
  loader: (args) => load(args, "/me", "/me/passkeys", "/me/identities"),
  component: SecurityScreen,
})
