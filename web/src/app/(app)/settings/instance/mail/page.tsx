import type { Metadata } from "next"
import { MailScreen } from "@/features/instance/mail-screen"

export const metadata: Metadata = { title: "Mail" }

export default function Page() {
  return <MailScreen />
}
