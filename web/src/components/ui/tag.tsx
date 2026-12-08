import type { ReactNode } from "react"
import styles from "./tag.module.css"

// A small outlined label for a fixed property, like Protected. Not for status.
export function Tag({ children }: { children: ReactNode }) {
  return <span className={styles.tag}>{children}</span>
}
