import { createFileRoute } from "@tanstack/react-router"
import { ProjectPolicyScreen } from "@/features/deploy-controls/runtime-policy"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/projects/$projectId/policy")({
  staticData: { title: "Runtime policy and quota" },
  loader: (args) => load(args, `/projects/${args.params.projectId}`, `/projects/${args.params.projectId}/runtime-policy`),
  component: Page,
})

function Page() {
  const { projectId } = Route.useParams()
  return <ProjectPolicyScreen key={projectId} projectId={projectId} />
}
