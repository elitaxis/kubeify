import { createFileRoute } from "@tanstack/react-router"
import { ProjectActivityScreen } from "@/features/activity/project-activity"
import { load } from "@/lib/data"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/projects/$projectId/activity")({
  staticData: { title: "Activity" },
  validateSearch: searchParams("kind", "environment", "actor"),
  loader: (args) => load(args, `/projects/${args.params.projectId}`),
  component: Page,
})

function Page() {
  const { projectId } = Route.useParams()
  return <ProjectActivityScreen key={projectId} projectId={projectId} />
}
