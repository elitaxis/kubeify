import { createFileRoute, Outlet } from "@tanstack/react-router"
import { AppShell } from "@/components/shell/app-shell"

// The design kit renders in the bare shell: no session, no org.
export const Route = createFileRoute("/_kit")({
  component: () => (
    <AppShell>
      <Outlet />
    </AppShell>
  ),
})
