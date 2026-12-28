import { createFileRoute } from "@tanstack/react-router"
import { ProjectNotificationsScreen } from "@/features/notifications/project-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/projects/$projectId/notifications")({
  staticData: { title: "Notifications" },
  loader: (args) => load(args, `/projects/${args.params.projectId}`, `/projects/${args.params.projectId}/notification-rules`, "/notifications/catalog"),
  component: Page,
})

function Page() {
  const { projectId } = Route.useParams()
  return <ProjectNotificationsScreen key={projectId} projectId={projectId} />
}
