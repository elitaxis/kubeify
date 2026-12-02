import type { Metadata } from "next"
import { ServerScreen } from "@/features/servers/server-screen"

export const metadata: Metadata = { title: "Server terminal" }

export default async function Page({ params }: PageProps<"/servers/[serverId]/terminal">) {
  const { serverId } = await params
  return <ServerScreen serverId={serverId} tab="terminal" />
}
