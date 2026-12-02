import type { Metadata } from "next"
import { RolesScreen } from "@/features/settings/roles-screen"

export const metadata: Metadata = { title: "Roles" }

export default function Page() {
  return <RolesScreen />
}
