"use client"

import type { ReactNode } from "react"
import { Button } from "./button"
import { ContourField } from "./contour"
import styles from "./empty-state.module.css"

export interface EmptyStateAction {
  label: string
  onAction?: () => void
  // Shown beside a disabled action whose API does not exist yet; never fake the action.
  unavailableReason?: string
}

export interface EmptyStateProps {
  id: string
  title: string
  children: ReactNode
  steps?: readonly string[]
  action: EmptyStateAction
  seed?: number
}

export function EmptyState({ id, title, children, steps, action, seed = 1 }: EmptyStateProps) {
  const titleId = `${id}-title`
  const reasonId = `${id}-reason`
  const unavailable = Boolean(action.unavailableReason)
  return (
    <section className={styles.empty} aria-labelledby={titleId}>
      <div className={styles.text}>
        <h2 id={titleId} className={styles.title}>
          {title}
        </h2>
        <div className={styles.body}>{children}</div>
        {steps && steps.length > 0 ? (
          <ol className={styles.steps}>
            {steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        ) : null}
        <div className={styles.actions}>
          <Button
            variant="primary"
            disabled={unavailable}
            focusableWhenDisabled={unavailable}
            aria-describedby={unavailable ? reasonId : undefined}
            onClick={action.onAction}
          >
            {action.label}
          </Button>
          {unavailable ? (
            <p id={reasonId} className={styles.reason}>
              {action.unavailableReason}
            </p>
          ) : null}
        </div>
      </div>
      <ContourField className={styles.figure} seed={seed} />
    </section>
  )
}
