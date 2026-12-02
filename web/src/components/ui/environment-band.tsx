import { Lock } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import type { ReactNode } from "react"
import { Status, type Tone } from "./status"
import styles from "./environment-band.module.css"

export interface EnvironmentSummary {
  name: string
  href: Route
  tone: Tone
  status: string
  detail?: string
  protectedEnv?: boolean
}

// A project's environments side by side; the current one is marked along the top edge in ink.
export function EnvironmentBand({ label = "Environments", environments, current }: { label?: string; environments: readonly EnvironmentSummary[]; current: string }) {
  return (
    <nav aria-label={label}>
      <ul className={styles.band} style={{ gridTemplateColumns: `repeat(${environments.length}, minmax(0, 1fr))` }}>
        {environments.map((env) => (
          <li key={env.name} className={styles.item}>
            <Link href={env.href} className={styles.env} aria-current={env.name === current ? "page" : undefined}>
              <span className={styles.top}>
                <span className={styles.name} translate="no">
                  {env.name}
                </span>
                {env.protectedEnv ? (
                  <span className={styles.tag}>
                    <Lock aria-hidden="true" />
                    Protected
                  </span>
                ) : null}
              </span>
              <span className={styles.line}>
                <Status tone={env.tone} label={env.status} className={styles.status} />
                {env.detail ? (
                  <>
                    <span className={styles.sep} aria-hidden="true">
                      ·
                    </span>
                    <span>{env.detail}</span>
                  </>
                ) : null}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  )
}

// A small outlined label for a fixed property, like Protected. Not for status.
export function Tag({ children }: { children: ReactNode }) {
  return <span className={styles.tag}>{children}</span>
}
