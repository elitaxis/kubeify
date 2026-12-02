import type { ReactNode } from "react"
import { AppShell } from "@/components/shell/app-shell"
import { sampleWorkspace } from "@/gallery/fixtures"

// Screen mocks show the shell as it will look with an org, projects and a signed-in person.
export default function MockLayout({ children }: { children: ReactNode }) {
  return <AppShell workspace={sampleWorkspace}>{children}</AppShell>
}
