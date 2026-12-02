import type { Metadata } from "next"
import { KeysScreen } from "@/features/instance/mail-screen"

export const metadata: Metadata = { title: "Encryption keys" }

export default function Page() {
  return <KeysScreen />
}
