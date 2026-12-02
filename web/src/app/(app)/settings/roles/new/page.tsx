import type { Metadata } from "next"
import { RoleScreen } from "@/features/settings/roles-screen"

export const metadata: Metadata = { title: "New role" }

export default function Page() {
  return <RoleScreen roleId={null} />
}
