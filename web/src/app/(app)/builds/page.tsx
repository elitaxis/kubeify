import type { Metadata } from "next"
import { BuildsScreen } from "@/features/builds/builds-screen"

export const metadata: Metadata = { title: "Builds" }

export default function BuildsPage() {
  return <BuildsScreen />
}
