"use client"

import { useState, type ReactNode } from "react"
import { Button } from "./button"
import { Status } from "./status"
import styles from "./approval-card.module.css"

export type ApprovalState = "pending" | "approved" | "rejected"

export interface ApprovalCardProps {
  id: string
  title: string
  requester: string
  requestedLabel: string
  environment: string
  reason?: string
  change: ReactNode
  expiresLabel: string
  policy: string
  // The one action this view exists for gets the primary button; in a list, every card stays secondary.
  emphasis?: boolean
  canApprove?: boolean
  deniedReason?: string
  onApprove?: () => void | Promise<void>
  onReject?: () => void | Promise<void>
  defaultState?: ApprovalState
}

const stateLabel: Record<ApprovalState, { tone: "pending" | "success" | "danger"; label: string }> = {
  pending: { tone: "pending", label: "Waiting for approval" },
  approved: { tone: "success", label: "Approved" },
  rejected: { tone: "danger", label: "Rejected" },
}

export function ApprovalCard({
  id,
  title,
  requester,
  requestedLabel,
  environment,
  reason,
  change,
  expiresLabel,
  policy,
  emphasis = false,
  canApprove = true,
  deniedReason,
  onApprove,
  onReject,
  defaultState = "pending",
}: ApprovalCardProps) {
  const [state, setState] = useState<ApprovalState>(defaultState)
  const titleId = `${id}-title`
  const deniedId = `${id}-denied`
  const view = stateLabel[state]
  return (
    <article className={styles.card} data-state={state} aria-labelledby={titleId}>
      <div className={styles.head}>
        <h3 id={titleId} className={styles.title}>
          {title}
        </h3>
        <Status tone={view.tone} label={view.label} live />
      </div>
      <div className={styles.meta}>
        <span>
          Requested by <strong>{requester}</strong>, {requestedLabel}
        </span>
        <span translate="no">{environment}</span>
        {state === "pending" ? <span>{expiresLabel}</span> : null}
      </div>
      {reason ? <p className={styles.reason}>{reason}</p> : null}
      {change}
      {state === "pending" ? (
        <div className={styles.footer}>
          <Button
            variant={emphasis ? "primary" : "secondary"}
            disabled={!canApprove}
            focusableWhenDisabled
            aria-describedby={!canApprove && deniedReason ? deniedId : undefined}
            onClick={async () => {
              await onApprove?.()
              setState("approved")
            }}
          >
            Approve and Deploy
          </Button>
          <Button
            variant="ghost"
            disabled={!canApprove}
            focusableWhenDisabled
            onClick={async () => {
              await onReject?.()
              setState("rejected")
            }}
          >
            Reject
          </Button>
          <p id={deniedId} className={styles.policy}>
            {!canApprove && deniedReason ? deniedReason : policy}
          </p>
        </div>
      ) : null}
    </article>
  )
}
