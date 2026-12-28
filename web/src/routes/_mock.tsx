import { createFileRoute, Outlet } from "@tanstack/react-router"
import { AppShell } from "@/components/shell/app-shell"
import { sampleWorkspace } from "@/gallery/fixtures"

// Screen mocks show the shell as it will look with an org, projects and a signed-in person.
export const Route = createFileRoute("/_mock")({
  component: () => (
    <AppShell workspace={sampleWorkspace}>
      <Outlet />
    </AppShell>
  ),
})
