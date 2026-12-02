import type { Metadata } from "next"
import { KeysScreen } from "@/features/instance/keys-screen"

export const metadata: Metadata = { title: "Encryption keys" }

export default function Page() {
  return <KeysScreen />
}
