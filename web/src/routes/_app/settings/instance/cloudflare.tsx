import { createFileRoute } from "@tanstack/react-router"
import { InstanceCloudflareScreen } from "@/features/cloudflare/cloudflare-screen"

export const Route = createFileRoute("/_app/settings/instance/cloudflare")({
  staticData: { title: "Cloudflare" },
  component: InstanceCloudflareScreen,
})
