import { createFileRoute } from "@tanstack/react-router"
import { ProviderScreen } from "@/features/instance/providers-screen"

export const Route = createFileRoute("/_app/settings/instance/providers/$providerId")({
  staticData: { title: "Sign-in provider" },
  component: Page,
})

function Page() {
  const { providerId } = Route.useParams()
  return <ProviderScreen key={providerId} providerId={providerId} />
}
