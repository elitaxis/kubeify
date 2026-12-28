import { createFileRoute } from "@tanstack/react-router"
import { RequestScreen } from "@/features/deploy-controls/requests"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/projects/approvals/$requestId")({
  staticData: { title: "Deployment request" },
  loader: (args) => load(args, `/deployment-requests/${args.params.requestId}`),
  component: Page,
})

function Page() {
  const { requestId } = Route.useParams()
  return <RequestScreen key={requestId} requestId={requestId} />
}
