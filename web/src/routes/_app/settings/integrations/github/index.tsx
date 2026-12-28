import { createFileRoute } from "@tanstack/react-router"
import { GithubAppsScreen } from "@/features/github/github-settings"

export const Route = createFileRoute("/_app/settings/integrations/github/")({
  staticData: { title: "GitHub" },
  component: GithubAppsScreen,
})
