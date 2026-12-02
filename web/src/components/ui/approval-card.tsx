"use client"

import { Check, Lock } from "lucide-react"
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
  // Short facts after the requester, like "2 variables changed".
  summary?: string
  environment?: string
  reason?: string
  change: ReactNode
  expiresLabel?: string
  policy: string
  // The one action this view exists for gets the primary button; in a list, every card stays secondary.
  emphasis?: boolean
  canApprove?: boolean
  deniedReason?: string
  onApprove?: () => void | Promise<void>
  onReject?: () => void | Promise<void>
  defaultState?: ApprovalState
}

const decided: Record<Exclude<ApprovalState, "pending">, { tone: "success" | "danger"; label: string }> = {
  approved: { tone: "success", label: "Approved" },
  rejected: { tone: "danger", label: "Rejected" },
}

// A pending change, framed because it's one object: what, who, the diff, and who may approve it.
export function ApprovalCard({
  id,
  title,
  requester,
  requestedLabel,
  summary,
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
  const policyId = `${id}-policy`
  const facts = [requestedLabel, summary, state === "pending" ? expiresLabel : undefined].filter(Boolean)
  return (
    <article className={styles.card} data-state={state} data-environment={environment} aria-labelledby={titleId}>
      <div className={styles.head}>
        <div className={styles.text}>
          <h3 id={titleId} className={styles.title}>
            {title}
          </h3>
          <p className={styles.by}>
            Requested by {requester}
            {facts.map((fact) => (
              <span key={fact}>
                <span className={styles.sep} aria-hidden="true">
                  {" · "}
                </span>
                {fact}
              </span>
            ))}
          </p>
          {reason ? <p className={styles.reason}>{reason}</p> : null}
        </div>
        {state === "pending" ? (
          <div className={styles.actions}>
            <Button
              variant="ghost"
              disabled={!canApprove}
              focusableWhenDisabled
              aria-describedby={!canApprove ? policyId : undefined}
              onClick={async () => {
                await onReject?.()
                setState("rejected")
              }}
            >
              Reject
            </Button>
            <Button
              variant={emphasis ? "primary" : "secondary"}
              disabled={!canApprove}
              focusableWhenDisabled
              aria-describedby={!canApprove ? policyId : undefined}
              onClick={async () => {
                await onApprove?.()
                setState("approved")
              }}
            >
              <Check aria-hidden="true" />
              Approve
            </Button>
          </div>
        ) : (
          <div className={styles.decided}>
            <Status tone={decided[state].tone} label={decided[state].label} live />
          </div>
        )}
      </div>
      <div className={styles.change}>{change}</div>
      <p id={policyId} className={styles.policy}>
        <Lock aria-hidden="true" />
        <span>{!canApprove && deniedReason ? deniedReason : policy}</span>
      </p>
    </article>
  )
}
