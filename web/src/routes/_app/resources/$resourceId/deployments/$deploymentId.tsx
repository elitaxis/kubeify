import { createFileRoute } from "@tanstack/react-router"
import { DeploymentPage } from "@/features/resources/tab-pages"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/resources/$resourceId/deployments/$deploymentId")({
  staticData: { title: "Deploy" },
  loader: (args) => load(args, `/resources/${args.params.resourceId}`, `/deployments/${args.params.deploymentId}`),
  component: Page,
})

function Page() {
  const { resourceId, deploymentId } = Route.useParams()
  return <DeploymentPage key={`${resourceId}/${deploymentId}`} resourceId={resourceId} deploymentId={deploymentId} />
}
