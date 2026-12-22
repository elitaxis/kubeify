"use client"

import Link from "next/link"
import { useRouter } from "next/navigation"
import { useResourceLinks } from "@/features/resources/links"
import { navigate } from "@/lib/navigation"
import { useState, type ReactNode } from "react"
import { buttonClass } from "@/components/ui/button-class"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { notify } from "@/components/ui/toast"
import type { Deployment, DeploymentRequest, Environment, Resource } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import type { Permissions } from "@/lib/workspace"
import { controlRefusal, policyRules, dimensionWord, formatDimension, formatWhen, requestHref, ruleLabel, triggerRelease, type Refusal } from "./model"
import styles from "./controls.module.css"

// What a deploy control said, in plain words: the rule, source, window or limit it names.
export function RefusalNotice({ refusal, environment }: { refusal: Refusal; environment?: string }) {
  const where = environment ? ` to ${environment}` : ""
  switch (refusal.reason) {
    case "frozen":
      return (
        <Notice tone="warning" title={`Deploys${where} are frozen until ${formatWhen(refusal.until)}`} live>
          {refusal.window.name}
          {refusal.window.reason ? `: ${refusal.window.reason}` : ""}
        </Notice>
      )
    case "source_not_allowed":
      return (
        <Notice tone="danger" title={`This ${refusal.source?.kind ?? "source"} isn’t allowed${environment ? ` in ${environment}` : ""}`} live>
          {refusal.detail} The environment’s allowed sources decide what can deploy.
        </Notice>
      )
    case "policy_violation":
      return (
        <Notice tone="danger" title={`Blocked by a safety rule: ${ruleLabel(refusal.rule)}`} live>
          {policyRules.find((item) => item.key === refusal.rule)?.help ?? refusal.detail}
          {policyRules.some((item) => item.key === refusal.rule) ? " Change the app’s settings, or ask an organization admin to change the safety rules." : ""}
        </Notice>
      )
    case "quota_exceeded":
      return (
        <Notice tone="danger" title={refusal.quota ? `Over the ${refusal.quota.scope === "org" ? "organization" : refusal.quota.scope} limit for ${dimensionWord(refusal.quota.dimension)}` : "Over a limit"} live>
          {refusal.quota && !refusal.quota.missing_limit ? `The limit is ${formatDimension(refusal.quota.dimension, refusal.quota.limit)}; this change would use ${formatDimension(refusal.quota.dimension, refusal.quota.used)}. ` : ""}
          {refusal.detail}
        </Notice>
      )
  }
}

export function RequestCreatedNotice({ request }: { request: DeploymentRequest }) {
  return (
    <Notice
      tone="pending"
      title="Waiting for approval"
      live
      action={
        <Link href={requestHref(request.id)} className="link">
          Open request #{request.number}
        </Link>
      }
    >
      {request.environment_name} is protected. It needs {request.required_approvals === 1 ? "one approval" : `${request.required_approvals} approvals`} from someone other than you, and the request expires {formatWhen(request.expires_at)}.
    </Notice>
  )
}

interface ReleaseState {
  refusal: Refusal | null
  request: DeploymentRequest | null
  override: boolean
  reason: string
  emergency: boolean
}

const fresh: ReleaseState = { refusal: null, request: null, override: false, reason: "", emergency: false }

interface ReleaseDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  resource: Resource
  environment?: Environment
  perms: Permissions
  title: string
  description: ReactNode
  submitLabel: string
  // Path under /resources/{id}/ and the trigger's own fields.
  action: { path: "deploy" | "redeploy" | "rollback"; body?: Record<string, unknown> }
  // Successful starts: what the toast says.
  started: (deployment: Deployment) => string
  children?: ReactNode
}

// Deploy, redeploy and rollback with the deploy controls in the loop: a protected environment answers with a
// request, a freeze can be overridden by people allowed to, and every other refusal names its rule.
export function ReleaseDialog({ open, onOpenChange, resource, environment, perms, title, description, submitLabel, action, started, children }: ReleaseDialogProps) {
  const router = useRouter()
  const links = useResourceLinks()
  const [state, setState] = useState<ReleaseState>(fresh)
  const set = (patch: Partial<ReleaseState>) => setState((current) => ({ ...current, ...patch }))
  const rollback = action.path === "rollback"
  const canEmergency = rollback && perms.can("deploy:emergency_rollback")
  const canOverride = perms.can("deploy:override_freeze")
  const frozen = state.refusal?.reason === "frozen"
  const needsReason = state.override || state.emergency
  const protectedEnv = Boolean(environment?.protected) && action.path !== "redeploy"

  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setState(fresh)
        onOpenChange(next)
      }}
      size="lg"
      title={title}
      description={description}
      submitLabel={state.emergency ? "Roll back now" : state.override ? `${submitLabel} anyway` : submitLabel}
      submitDisabled={needsReason && !state.reason.trim()}
      footer={
        state.request ? (
          <>
            <DialogDone label="Close" variant="secondary" />
            <Link href={requestHref(state.request.id)} className={buttonClass({ variant: "primary" })}>
              Open the request
            </Link>
          </>
        ) : undefined
      }
      onSubmit={async () => {
        const body: Record<string, unknown> = { idempotency_key: crypto.randomUUID(), ...action.body }
        if (state.reason.trim()) body.reason = state.reason.trim()
        if (state.override) body.override_freeze = true
        if (state.emergency) body.emergency = true
        try {
          const outcome = await triggerRelease(`/resources/${resource.id}/${action.path}`, body)
          await invalidate(`/resources/${resource.id}`, (key) => key.startsWith(`/orgs/${resource.org_id}/deployment-requests`))
          if (outcome.kind === "request") {
            set({ request: outcome.request, refusal: null })
            return false
          }
          notify.success(started(outcome.deployment))
          navigate(router, links.deployment(resource.id, outcome.deployment.id))
        } catch (caught) {
          const refusal = controlRefusal(caught)
          if (!refusal) throw caught
          set({ refusal })
          return false
        }
      }}
    >
      {state.request ? (
        <RequestCreatedNotice request={state.request} />
      ) : (
        <>
          {children}
          {state.refusal ? <RefusalNotice refusal={state.refusal} environment={environment?.name} /> : null}
          {frozen && canOverride && !state.emergency ? (
            <CheckboxField
              label="Override the freeze"
              description="Lets you deploy during a freeze. The override and your reason are recorded in the audit log."
              checked={state.override}
              onCheckedChange={(checked: boolean) => set({ override: checked })}
            />
          ) : null}
          {frozen && !canOverride ? <p className={styles.note}>Only people allowed to override a freeze can deploy before it ends.</p> : null}
          {canEmergency && (protectedEnv || frozen) ? (
            <CheckboxField
              label="Emergency rollback"
              description="Skips approval and any deploy freeze. Recorded in the audit log with your reason."
              checked={state.emergency}
              onCheckedChange={(checked: boolean) => set({ emergency: checked, override: false })}
            />
          ) : null}
          {needsReason ? (
            <FormField label="Reason" description="Required. Recorded in the audit log.">
              <TextInput value={state.reason} onValueChange={(value: string) => set({ reason: value })} maxLength={1000} required autoFocus />
            </FormField>
          ) : protectedEnv ? (
            <>
              <Notice tone="idle" title={`${environment?.name ?? "This environment"} is protected`}>
                This {rollback ? "rollback" : "deploy"} waits for approval before it starts.
              </Notice>
              <FormField label="Note for approvers" description="Optional.">
                <TextInput value={state.reason} onValueChange={(value: string) => set({ reason: value })} maxLength={1000} />
              </FormField>
            </>
          ) : null}
        </>
      )}
    </TaskDialog>
  )
}

export function RollbackDialog({
  target,
  forward = false,
  open,
  onOpenChange,
  resource,
  environment,
  perms,
}: {
  target: Deployment
  // The target is newer than the release running now (after a rollback): "Return to #2".
  forward?: boolean
  open: boolean
  onOpenChange: (open: boolean) => void
  resource: Resource
  environment?: Environment
  perms: Permissions
}) {
  return (
    <ReleaseDialog
      open={open}
      onOpenChange={onOpenChange}
      resource={resource}
      environment={environment}
      perms={perms}
      title={`${forward ? "Return" : "Roll back"} ${resource.name} to #${target.number}?`}
      description={`Runs version #${target.number} again with its image and settings. Nothing is rebuilt, and your saved variables and settings don’t change.`}
      submitLabel={`${forward ? "Return" : "Roll back"} to #${target.number}`}
      action={{ path: "rollback", body: { deployment_id: target.id } }}
      started={(deployment) => `${forward ? "Returning" : "Rolling back"} to #${target.number} (as #${deployment.number})`}
    />
  )
}
