import { createFileRoute } from "@tanstack/react-router"
import { EnvironmentSettingsScreen } from "@/features/deploy-controls/environment-screen"
import { load } from "@/lib/data"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/projects/$projectId/environments/$environmentId")({
  staticData: { title: "Environment settings" },
  validateSearch: searchParams("tab"),
  loader: (args) => load(args, `/projects/${args.params.projectId}`),
  component: Page,
})

function Page() {
  const { projectId, environmentId } = Route.useParams()
  return <EnvironmentSettingsScreen key={`${projectId}/${environmentId}`} projectId={projectId} environmentId={environmentId} />
}
