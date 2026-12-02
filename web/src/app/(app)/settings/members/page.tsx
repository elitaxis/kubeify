import type { Metadata } from "next"
import { MembersScreen } from "@/features/settings/members-screen"

export const metadata: Metadata = { title: "Members" }

export default function Page() {
  return <MembersScreen />
}
