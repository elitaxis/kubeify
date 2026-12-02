import type { Metadata } from "next"
import { ServerScreen } from "@/features/servers/server-screen"

export const metadata: Metadata = { title: "Server" }

export default async function Page({ params }: PageProps<"/servers/[serverId]">) {
  const { serverId } = await params
  return <ServerScreen serverId={serverId} tab="overview" />
}
