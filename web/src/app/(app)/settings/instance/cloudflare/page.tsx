import type { Metadata } from "next"
import { InstanceCloudflareScreen } from "@/features/cloudflare/cloudflare-screen"

export const metadata: Metadata = { title: "Cloudflare" }

export default function Page() {
  return <InstanceCloudflareScreen />
}
