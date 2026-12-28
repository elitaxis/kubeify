import { createFileRoute } from "@tanstack/react-router"
import { RoleScreen } from "@/features/settings/roles-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/settings/roles/new")({
  staticData: { title: "New role" },
  loader: (args) => load(args, "/permissions"),
  component: Page,
})

function Page() {
  return <RoleScreen roleId={null} />
}
