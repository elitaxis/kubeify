import type { Metadata } from "next"
import { ServerScreen } from "@/features/servers/server-screen"

export const metadata: Metadata = { title: "Server settings" }

export default async function Page({ params }: PageProps<"/servers/[serverId]/settings">) {
  const { serverId } = await params
  return <ServerScreen serverId={serverId} tab="settings" />
}
