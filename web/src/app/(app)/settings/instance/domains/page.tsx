import type { Metadata } from "next"
import { RoutingScreen } from "@/features/instance/routing-screen"

export const metadata: Metadata = { title: "Addresses" }

export default function Page() {
  return <RoutingScreen />
}
