import { createFileRoute } from "@tanstack/react-router"
import { ProviderScreen } from "@/features/instance/providers-screen"

export const Route = createFileRoute("/_app/settings/instance/providers/new")({
  staticData: { title: "Add provider" },
  component: Page,
})

function Page() {
  return <ProviderScreen providerId={null} />
}
