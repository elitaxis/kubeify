import { createFileRoute } from "@tanstack/react-router"
import { OrgCloudflareScreen } from "@/features/cloudflare/cloudflare-screen"

export const Route = createFileRoute("/_app/settings/cloudflare")({
  staticData: { title: "Cloudflare" },
  component: OrgCloudflareScreen,
})
