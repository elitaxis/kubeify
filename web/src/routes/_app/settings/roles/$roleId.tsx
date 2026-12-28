import { createFileRoute } from "@tanstack/react-router"
import { RoleScreen } from "@/features/settings/roles-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/settings/roles/$roleId")({
  staticData: { title: "Role" },
  loader: (args) => load(args, `/roles/${args.params.roleId}`, "/permissions"),
  component: Page,
})

function Page() {
  const { roleId } = Route.useParams()
  return <RoleScreen key={roleId} roleId={roleId} />
}
