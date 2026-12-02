import type { Metadata } from "next"
import { ServerScreen } from "@/features/servers/server-screen"

export const metadata: Metadata = { title: "Server workloads" }

export default async function Page({ params }: PageProps<"/servers/[serverId]/workloads">) {
  const { serverId } = await params
  return <ServerScreen serverId={serverId} tab="workloads" />
}
