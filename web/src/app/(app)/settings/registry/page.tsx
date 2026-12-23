import type { Metadata } from "next"
import { OrgRegistryScreen } from "@/features/operations/settings-screens"

export const metadata: Metadata = { title: "Image registry and Git" }

export default function Page() {
  return <OrgRegistryScreen />
}
