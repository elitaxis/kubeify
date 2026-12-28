import { createFileRoute } from "@tanstack/react-router"
import { GithubCallbackScreen } from "@/features/github/github-settings"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/settings/integrations/github/callback")({
  staticData: { title: "Connect GitHub" },
  validateSearch: searchParams("code", "state"),
  component: GithubCallbackScreen,
})
