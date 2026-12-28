import { createFileRoute } from "@tanstack/react-router"
import { ResourcePage } from "@/features/resources/tab-pages"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/resources/$resourceId/environment")({
  staticData: { title: "Environment" },
  loader: (args) => load(args, `/resources/${args.params.resourceId}`, `/resources/${args.params.resourceId}/variables`, `/resources/${args.params.resourceId}/variables/resolved`),
  component: Page,
})

function Page() {
  const { resourceId } = Route.useParams()
  return <ResourcePage key={resourceId} resourceId={resourceId} tab="environment" />
}
