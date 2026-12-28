import { createFileRoute } from "@tanstack/react-router"
import { ProjectSettingsScreen } from "@/features/projects/project-settings-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/projects/$projectId/settings")({
  staticData: { title: "Project settings" },
  loader: (args) => load(args, `/projects/${args.params.projectId}`),
  component: Page,
})

function Page() {
  const { projectId } = Route.useParams()
  return <ProjectSettingsScreen key={projectId} projectId={projectId} />
}
