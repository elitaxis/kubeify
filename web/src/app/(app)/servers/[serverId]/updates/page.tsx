import type { Metadata } from "next"
import { ServerScreen } from "@/features/servers/server-screen"

export const metadata: Metadata = { title: "Server updates" }

export default async function Page({ params }: PageProps<"/servers/[serverId]/updates">) {
  const { serverId } = await params
  return <ServerScreen serverId={serverId} tab="updates" />
}
