import type { ReactNode } from "react"
import styles from "./section.module.css"

// The one column of a settings page that has no list of pages beside it (a server's, a project's, an environment's):
// its rows, tables and notices are all this wide.
export function SettingsColumn({ children }: { children: ReactNode }) {
  return <div className={styles.column}>{children}</div>
}
