import type { Metadata } from "next"
import { NetworkScreen } from "@/features/instance/network-screen"

export const metadata: Metadata = { title: "Private network" }

export default function Page() {
  return <NetworkScreen />
}
