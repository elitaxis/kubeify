import { createFileRoute } from "@tanstack/react-router"
import { ResourceBackupsScreen } from "@/features/backups/resource-backups"
import { load } from "@/lib/data"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/backups/resources/$resourceId")({
  staticData: { title: "Resource backups" },
  validateSearch: searchParams("new"),
  loader: (args) => load(args, `/resources/${args.params.resourceId}`),
  component: Page,
})

function Page() {
  const { resourceId } = Route.useParams()
  return <ResourceBackupsScreen key={resourceId} resourceId={resourceId} />
}
