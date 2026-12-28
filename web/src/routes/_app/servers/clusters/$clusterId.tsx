import { createFileRoute } from "@tanstack/react-router"
import { ClusterScreen } from "@/features/clusters/cluster-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/servers/clusters/$clusterId")({
  staticData: { title: "Cluster" },
  loader: (args) => load(args, `/clusters/${args.params.clusterId}`),
  component: Page,
})

function Page() {
  const { clusterId } = Route.useParams()
  return <ClusterScreen key={clusterId} clusterId={clusterId} />
}
