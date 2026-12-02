import type { ReactNode } from "react"
import { Button } from "./button"
import styles from "./empty-state.module.css"

export interface EmptyStateProps {
  id: string
  title: string
  children: ReactNode
  steps?: readonly string[]
  action: { label: string; unavailableReason: string }
}

// The action stays visible but disabled until the API behind it exists, with the reason beside it.
export function EmptyState({ id, title, children, steps, action }: EmptyStateProps) {
  const titleId = `${id}-title`
  const reasonId = `${id}-reason`
  return (
    <section className={styles.empty} aria-labelledby={titleId}>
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
        <Button variant="primary" disabled focusableWhenDisabled aria-describedby={reasonId}>
          {action.label}
        </Button>
        <p id={reasonId} className={styles.reason}>
          {action.unavailableReason}
        </p>
      </div>
    </section>
  )
}
