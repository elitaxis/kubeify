import type { ReactNode } from "react"
import { AccountShell } from "@/features/settings/settings-body"

export default function AccountLayout({ children }: { children: ReactNode }) {
  return <AccountShell>{children}</AccountShell>
}
