"use client"

import type { ReactNode } from "react"
import { RequireSession, SessionProvider } from "@/lib/session"
import { WorkspaceProvider } from "@/lib/workspace"
import { LiveShell } from "./live-shell"
import styles from "./shell.module.css"

function Placeholder() {
  return (
    <main id="main" className={styles.placeholder} aria-busy="true">
      <span className="visually-hidden" role="status">
        Loading…
      </span>
    </main>
  )
}

// Signed-in pages: the session check runs first, then the org and its projects load into the shell.
export function AppFrame({ children }: { children: ReactNode }) {
  return (
    <SessionProvider>
      <RequireSession fallback={<Placeholder />}>
        <WorkspaceProvider>
          <LiveShell>{children}</LiveShell>
        </WorkspaceProvider>
      </RequireSession>
    </SessionProvider>
  )
}
