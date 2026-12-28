import { createFileRoute } from "@tanstack/react-router"
import { GithubAppScreen } from "@/features/github/github-settings"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/settings/integrations/github/$appId")({
  staticData: { title: "GitHub app" },
  loader: (args) => load(args, `/github/apps/${args.params.appId}`),
  component: Page,
})

function Page() {
  const { appId } = Route.useParams()
  return <GithubAppScreen key={appId} appId={appId} />
}
