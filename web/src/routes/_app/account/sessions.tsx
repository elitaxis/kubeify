import { createFileRoute } from "@tanstack/react-router"
import { SessionsScreen } from "@/features/account/sessions-tokens"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/account/sessions")({
  staticData: { title: "Sessions" },
  loader: (args) => load(args, "/me/sessions"),
  component: SessionsScreen,
})
