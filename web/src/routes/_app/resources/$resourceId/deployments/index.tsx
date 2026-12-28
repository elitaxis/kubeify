import { createFileRoute } from "@tanstack/react-router"
import { ResourcePage } from "@/features/resources/tab-pages"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/resources/$resourceId/deployments/")({
  staticData: { title: "Deployments" },
  loader: (args) => load(args, `/resources/${args.params.resourceId}`),
  component: Page,
})

function Page() {
  const { resourceId } = Route.useParams()
  return <ResourcePage key={resourceId} resourceId={resourceId} tab="deployments" />
}
