import { createFileRoute } from "@tanstack/react-router"
import { NewResourceScreen } from "@/features/resources/new-resource-screen"
import { load } from "@/lib/data"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/projects/$projectId/new")({
  staticData: { title: "New resource" },
  validateSearch: searchParams("environment", "kind", "prefill"),
  loader: (args) => load(args, `/projects/${args.params.projectId}`, "/databases/catalogue"),
  component: Page,
})

function Page() {
  const { projectId } = Route.useParams()
  return <NewResourceScreen key={projectId} projectId={projectId} />
}
