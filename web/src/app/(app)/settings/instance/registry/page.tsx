import type { Metadata } from "next"
import { InstanceRegistryScreen } from "@/features/operations/settings-screens"

export const metadata: Metadata = { title: "Image registry" }

export default function Page() {
  return <InstanceRegistryScreen />
}
