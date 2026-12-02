import type { Metadata } from "next"
import { RoleScreen } from "@/features/settings/roles-screen"

export const metadata: Metadata = { title: "Role" }

export default async function Page({ params }: PageProps<"/settings/roles/[roleId]">) {
  const { roleId } = await params
  return <RoleScreen roleId={roleId} />
}
