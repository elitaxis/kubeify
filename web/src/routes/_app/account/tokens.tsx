import { createFileRoute } from "@tanstack/react-router"
import { TokensScreen } from "@/features/account/sessions-tokens"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/account/tokens")({
  staticData: { title: "API tokens" },
  loader: (args) => load(args, "/me/tokens"),
  component: TokensScreen,
})
