import { Outlet } from "@tanstack/react-router"
import { RequireSession } from "@/lib/session"
import { WorkspaceProvider } from "@/lib/workspace"
import { LiveShell } from "./live-shell"
import styles from "./shell.module.css"

export function AppPlaceholder() {
  return (
    <main id="main" className={styles.placeholder} aria-busy="true">
      <span className="visually-hidden" role="status">
        Loading…
      </span>
    </main>
  )
}

// Signed-in pages: the route's guard checks the session first, then the org and its projects load into the shell.
export function AppFrame() {
  return (
    <RequireSession fallback={<AppPlaceholder />}>
      <WorkspaceProvider>
        <LiveShell>
          <Outlet />
        </LiveShell>
      </WorkspaceProvider>
    </RequireSession>
  )
}
