import type { Metadata } from "next"
import { ServersScreen } from "@/features/servers/servers-screen"

export const metadata: Metadata = { title: "Servers" }

export default function Page() {
  return <ServersScreen />
}
