import { createFileRoute } from "@tanstack/react-router"
import { ProjectCanvasScreen } from "@/features/canvas/canvas-screen"
import { load } from "@/lib/data"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/projects/$projectId/")({
  staticData: { title: "Project" },
  validateSearch: searchParams("environment", "view", "resource", "tab", "deployment", "panel", "new", "repo", "engine"),
  loader: (args) => load(args, `/projects/${args.params.projectId}`, "/databases/catalogue"),
  component: Page,
})

function Page() {
  const { projectId } = Route.useParams()
  return <ProjectCanvasScreen key={projectId} projectId={projectId} />
}
