import { useSelector } from "@tanstack/react-form"
import { useState, type ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { useResourceLinks } from "@/features/resources/links"
import { useGo } from "@/lib/navigation"
import { announce } from "@/components/ui/announce"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { buttonClass } from "@/components/ui/button-class"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import type { Deployment, DeploymentRequest, Environment, Resource } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import type { Permissions } from "@/lib/workspace"
import { controlRefusal, policyRules, dimensionWord, formatDimension, formatWhen, requestLink, ruleLabel, triggerRelease, type Refusal } from "./model"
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
        <Link {...requestLink(request.id)} className="link">
          Open request #{request.number}
        </Link>
      }
    >
      {request.environment_name} is protected. It needs {request.required_approvals === 1 ? "one approval" : `${request.required_approvals} approvals`} from someone other than you, and the request expires {formatWhen(request.expires_at)}.
    </Notice>
  )
}

const fresh = { reason: "", override_freeze: false, emergency: false }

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
  const go = useGo()
  const links = useResourceLinks()
  const [refusal, setRefusal] = useState<Refusal | null>(null)
  const [request, setRequest] = useState<DeploymentRequest | null>(null)
  const form = useAppForm({
    defaultValues: fresh,
    onSubmit: async ({ value }) => {
      const body: Record<string, unknown> = { idempotency_key: crypto.randomUUID(), ...action.body }
      if (value.reason.trim()) body.reason = value.reason.trim()
      if (value.override_freeze) body.override_freeze = true
      if (value.emergency) body.emergency = true
      const outcome = await triggerRelease(`/resources/${resource.id}/${action.path}`, body)
      await invalidate(`/resources/${resource.id}`, (key) => key.startsWith(`/orgs/${resource.org_id}/deployment-requests`))
      if (outcome.kind === "request") {
        setRequest(outcome.request)
        setRefusal(null)
        return
      }
      announce(started(outcome.deployment))
      go(links.deployment(resource.id, outcome.deployment.id))
      form.reset()
      setRefusal(null)
      onOpenChange(false)
    },
  })
  const { reason, override_freeze: override, emergency } = useSelector(form.store, (state) => state.values)
  const rollback = action.path === "rollback"
  const canEmergency = rollback && perms.can("deploy:emergency_rollback")
  const canOverride = perms.can("deploy:override_freeze")
  const frozen = refusal?.reason === "frozen"
  const needsReason = override || emergency
  const protectedEnv = Boolean(environment?.protected) && action.path !== "redeploy"

  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          form.reset()
          setRefusal(null)
          setRequest(null)
        }
        onOpenChange(next)
      }}
      size="lg"
      title={title}
      description={description}
      submitLabel={emergency ? "Roll back now" : override ? `${submitLabel} anyway` : submitLabel}
      submitDisabled={needsReason && !reason.trim()}
      footer={
        request ? (
          <>
            <DialogDone label="Close" variant="secondary" />
            <Link {...requestLink(request.id)} className={buttonClass({ variant: "primary" })}>
              Open the request
            </Link>
          </>
        ) : undefined
      }
      onSubmit={async () => {
        try {
          // Every error is said above the buttons, or is a refusal with a notice of its own.
          return await submitDialog(form, { keepOpen: true, errorsFor: () => ({}) })
        } catch (caught) {
          const refused = controlRefusal(caught)
          if (!refused) throw caught
          setRefusal(refused)
          return false
        }
      }}
    >
      {request ? (
        <RequestCreatedNotice request={request} />
      ) : (
        <>
          {children}
          {refusal ? <RefusalNotice refusal={refusal} environment={environment?.name} /> : null}
          {frozen && canOverride && !emergency ? (
            <form.AppField name="override_freeze">
              {(field) => <field.Checkbox label="Override the freeze" description="Lets you deploy during a freeze. The override and your reason are recorded in the audit log." />}
            </form.AppField>
          ) : null}
          {frozen && !canOverride ? <p className={styles.note}>Only people allowed to override a freeze can deploy before it ends.</p> : null}
          {canEmergency && (protectedEnv || frozen) ? (
            <form.AppField name="emergency" listeners={{ onChange: () => form.setFieldValue("override_freeze", false) }}>
              {(field) => <field.Checkbox label="Emergency rollback" description="Skips approval and any deploy freeze. Recorded in the audit log with your reason." />}
            </form.AppField>
          ) : null}
          {needsReason ? (
            <form.AppField name="reason">{(field) => <field.Text label="Reason" description="Required. Recorded in the audit log." maxLength={1000} required autoFocus />}</form.AppField>
          ) : protectedEnv ? (
            <>
              <Notice tone="idle" title={`${environment?.name ?? "This environment"} is protected`}>
                This {rollback ? "rollback" : "deploy"} waits for approval before it starts.
              </Notice>
              <form.AppField name="reason">{(field) => <field.Text label="Note for approvers" description="Optional." maxLength={1000} />}</form.AppField>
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
