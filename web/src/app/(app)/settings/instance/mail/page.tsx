import type { Metadata } from "next"
import { MailScreen } from "@/features/instance/mail-screen"

export const metadata: Metadata = { title: "Email" }

export default function Page() {
  return <MailScreen />
}
