import type { ReactNode } from "react"
import { AppShell } from "@/components/shell/app-shell"

// The design kit renders in the bare shell: no session, no org.
export default function KitLayout({ children }: { children: ReactNode }) {
  return <AppShell>{children}</AppShell>
}
