"use client"

import type { Route } from "next"
import Link from "next/link"
import type { ReactNode } from "react"
import { Button } from "./button"
import { buttonClass } from "./button-class"
import styles from "./empty-state.module.css"

export interface EmptyStateAction {
  label: string
  onAction?: () => void
  // The action opens another page (a setting elsewhere) instead of acting here.
  href?: Route
  // Shown beside a disabled action whose API does not exist yet; never fake the action.
  unavailableReason?: string
}

export interface EmptyStateProps {
  id: string
  title: string
  // One short sentence at most. No how-to lists.
  children?: ReactNode
  // Leave it out when the person can't do anything about it and no one action would help.
  action?: EmptyStateAction
}

export function EmptyState({ id, title, children, action }: EmptyStateProps) {
  const titleId = `${id}-title`
  const reasonId = `${id}-reason`
  const unavailable = Boolean(action?.unavailableReason)
  return (
    <section className={styles.empty} aria-labelledby={titleId}>
      <h2 id={titleId} className={styles.title}>
        {title}
      </h2>
      {children ? <div className={styles.body}>{children}</div> : null}
      {action ? (
        <div className={styles.actions}>
          {action.href && !unavailable ? (
            <Link href={action.href} className={buttonClass({ variant: "primary" })}>
              {action.label}
            </Link>
          ) : (
            <Button
              variant="primary"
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
