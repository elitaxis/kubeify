import type { Metadata } from "next"
import { UpdatesScreen } from "@/features/instance/updates-screen"

export const metadata: Metadata = { title: "Updates" }

export default function Page() {
  return <UpdatesScreen />
}
