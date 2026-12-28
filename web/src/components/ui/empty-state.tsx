import type { ReactNode } from "react"
import { Link } from "@/components/ui/link"
import type { AppLink } from "@/lib/links"
import { Button } from "./button"
import { buttonClass } from "./button-class"
import styles from "./empty-state.module.css"

export interface EmptyStateAction {
  label: string
  onAction?: () => void
  // The action opens another page (a setting elsewhere) instead of acting here.
  link?: AppLink
  // The page already has its primary button (or a sibling empty state does): this one is a secondary button.
  secondary?: boolean
  // Shown beside a disabled action whose API does not exist yet; never fake the action.
  unavailableReason?: string
}

export interface EmptyStateProps {
  id: string
  // Leave it out inside a titled Section, whose own title already names the thing: the band then shows only its
  // sentence and action, under the Section's rule. `label` then names the region for assistive technology.
  title?: string
  label?: string
  // One short sentence at most. No how-to lists.
  children?: ReactNode
  // Leave it out when the person can't do anything about it and no one action would help.
  action?: EmptyStateAction
}

export function EmptyState({ id, title, label, children, action }: EmptyStateProps) {
  const titleId = `${id}-title`
  const reasonId = `${id}-reason`
  const unavailable = Boolean(action?.unavailableReason)
  return (
    <section className={styles.empty} data-untitled={title ? undefined : ""} aria-labelledby={title ? titleId : undefined} aria-label={title ? undefined : label}>
      {title ? (
        <h2 id={titleId} className={styles.title}>
          {title}
        </h2>
      ) : null}
      {children ? <div className={styles.body}>{children}</div> : null}
      {action ? (
        <div className={styles.actions}>
          {action.link && !unavailable ? (
            <Link {...action.link} className={buttonClass({ variant: action.secondary ? "secondary" : "primary" })}>
              {action.label}
            </Link>
          ) : (
            <Button
              variant={action.secondary ? "secondary" : "primary"}
              disabled={unavailable}
              focusableWhenDisabled={unavailable}
              aria-describedby={unavailable ? reasonId : undefined}
              onClick={action.onAction}
            >
              {action.label}
            </Button>
          )}
          {unavailable ? (
            <p id={reasonId} className={styles.reason}>
              {action.unavailableReason}
            </p>
          ) : null}
        </div>
      ) : null}
    </section>
  )
}
