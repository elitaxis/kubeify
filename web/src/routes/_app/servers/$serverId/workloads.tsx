import { createFileRoute } from "@tanstack/react-router"
import { ServerScreen } from "@/features/servers/server-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/servers/$serverId/workloads")({
  staticData: { title: "Server workloads" },
  loader: (args) => load(args, `/servers/${args.params.serverId}`),
  component: Page,
})

function Page() {
  const { serverId } = Route.useParams()
  return <ServerScreen key={serverId} serverId={serverId} tab="workloads" />
}
