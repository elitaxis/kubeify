import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { EmptyState } from "@/components/ui/empty-state"
import { Segmented } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { submitDialog, useAppForm, useFilters } from "@/components/ui/app-form"
import { notify } from "@/components/ui/toast"
import { ConfigDiff, countChanges } from "@/features/resources/config-diff"
import { shortCommit, shortDigest } from "@/features/resources/model"
import { deploymentLink, resourceLink } from "@/features/resources/pages"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import type { DeployOrigin, DeploymentRequest, DeploymentRequestList } from "@/lib/api/types"
import { apiKey, invalidate, useApi, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { useNow } from "@/lib/clock"
import { addressOf, linkTo } from "@/lib/links"
import { approvalsLink, cannotDecideText, decisionError, githubCommitUrl, githubWeb, requestLink, requestStatus, timeLeft } from "./model"
import styles from "./requests.module.css"

export function originLabel(origin: DeployOrigin | null | undefined): string | null {
  if (!origin) return null
  if (origin.kind === "pull_request") return `pull request #${origin.pull_request ?? "?"} from ${origin.branch}${origin.fork ? " (from a fork)" : ""}`
  if (origin.kind === "push") return `push to ${origin.branch}`
  if (origin.kind === "image_update") return `newer image of ${origin.repository}${origin.branch ? `:${origin.branch}` : ""}`
  return null
}

function requestTitle(request: DeploymentRequest): string {
  return request.trigger === "rollback" ? `Roll back ${request.resource_name} in ${request.environment_name}` : `Deploy ${request.resource_name} to ${request.environment_name}`
}

function requester(request: DeploymentRequest): string {
  if (!request.requested_by && request.requested_label === "system:image-updates") return "Image updates"
  if (!request.requested_by) return request.requested_label.startsWith("github:") ? `${request.requested_label.slice(7)} on GitHub` : "Kubeify"
  return request.requested_label
}

// Commit (linked to GitHub when the request came from there) or the image it would run.
function WhatRuns({ request }: { request: DeploymentRequest }) {
  const commit = shortCommit(request.commit)
  if (commit && request.origin?.provider === "github") {
    return (
      <a className={`link mono ${styles.ref}`} href={githubCommitUrl(request.origin.repository, request.origin.commit, request.origin.web_url)} target="_blank" rel="noreferrer">
        {request.origin.repository}@{commit}
        <span className="visually-hidden"> (opens GitHub)</span>
      </a>
    )
  }
  if (commit) return <span className={`mono ${styles.ref}`}>commit {commit}</span>
  const image = shortDigest(request.image_digest) ?? request.image
  return image ? <span className={`mono ${styles.ref}`}>{image}</span> : null
}

function refreshRequests(request: DeploymentRequest) {
  return invalidate(
    `/deployment-requests/${request.id}`,
    (key) => key.startsWith(`/orgs/${request.org_id}/deployment-requests`),
    `/resources/${request.resource_id}`,
    `/projects/${request.project_id}/activity`,
  )
}

export interface RequestCardProps {
  request: DeploymentRequest
  // The one card a page exists for gets the primary Approve; in lists every card stays secondary.
  emphasis?: boolean
  // Lists link the title to the request page.
  linked?: boolean
  // h2 where the card sits right under the page title, h3 inside a section.
  level?: 2 | 3
}

// A deployment request as one framed object: what, who, the diff, and who may decide.
export function RequestCard({ request, emphasis = false, linked = true, level = 3 }: RequestCardProps) {
  const Heading = level === 2 ? "h2" : "h3"
  const now = useNow(30_000)
  const [dialog, setDialog] = useState<"reject" | "cancel" | "diff" | null>(null)
  const [approving, setApproving] = useState(false)
  const status = requestStatus(request)
  const pending = request.state === "pending"
  const changes = countChanges(request.diff)
  const origin = originLabel(request.origin)
  const titleId = `request-${request.id}-title`
  const policyId = `request-${request.id}-policy`
  const denied = pending && !request.actions.can_decide ? cannotDecideText(request.actions.cannot_decide_reason) : undefined
  const title = requestTitle(request)
  const approvers = request.decisions.filter((item) => item.decision === "approve").map((item) => item.user_label.split("@")[0])

  const approve = async () => {
    setApproving(true)
    try {
      const result = await api.post<DeploymentRequest>(`/deployment-requests/${request.id}/approve`, {})
      notify.success(
        result.state === "dispatched" ? "Approved. The deploy started." : result.state === "approved" ? "Approved. It starts when it can." : `Approved (${result.approvals} of ${result.required_approvals})`,
        result.deployment_id ? { action: { label: "View deploy", href: addressOf(deploymentLink(result.resource_id, result.deployment_id)) } } : undefined,
      )
      await refreshRequests(request)
    } catch (caught) {
      notify.error("Couldn’t approve", { description: decisionError(caught) })
    } finally {
      setApproving(false)
    }
  }

  return (
    <article className={styles.card} aria-labelledby={titleId} data-state={request.state}>
      <div className={styles.text}>
        <Heading id={titleId} className={styles.title}>
          {linked ? <Link {...requestLink(request.id)}>{title}</Link> : title}
        </Heading>
        <ul className={styles.facts} aria-label="Details">
          <li>Requested by {requester(request)}</li>
          <li>{formatRelative(request.created_at, now || undefined)}</li>
          {origin ? <li>{origin}</li> : null}
          <li>
            <WhatRuns request={request} />
          </li>
          <li>
            {request.approvals} of {request.required_approvals} {request.required_approvals === 1 ? "approval" : "approvals"}
            {approvers.length ? ` (${approvers.join(", ")})` : ""}
          </li>
          {pending && now ? <li>{timeLeft(request.expires_at, now)}</li> : null}
        </ul>
        {request.reason ? <p className={styles.reason}>“{request.reason}”</p> : null}
        {!pending ? (
          <div>
            <Status tone={status.tone} label={status.label} detail={request.decided_label ? `by ${request.decided_label}` : undefined} />
            {request.decision_reason ? <p className={styles.comment}>{request.decision_reason}</p> : null}
            {request.blocked_message && request.state !== "dispatched" ? <p className={styles.comment}>{request.blocked_message}</p> : null}
          </div>
        ) : null}
      </div>
      {pending && (request.actions.can_decide || request.actions.can_cancel) ? (
        <div className={styles.actions}>
          {request.actions.can_cancel && !request.actions.can_decide ? (
            <Button variant="ghost" onClick={() => setDialog("cancel")}>
              Cancel request
            </Button>
          ) : null}
          {request.actions.can_decide ? (
            <>
              <Button variant="ghost" onClick={() => setDialog("reject")}>
                Reject
              </Button>
              <Button variant={emphasis ? "primary" : "secondary"} pending={approving} onClick={() => void approve()}>
                Approve
              </Button>
            </>
          ) : null}
        </div>
      ) : null}
      <div className={styles.foot}>
        <span id={policyId} className={styles.policy}>
          {denied ?? `Request #${request.number}`}
        </span>
        {changes > 0 ? (
          <button type="button" className={styles.linkButton} onClick={() => setDialog("diff")}>
            {!request.base_deployment_id ? "First version: see its configuration" : changes === 1 ? "1 configuration change" : `${changes} configuration changes`}
          </button>
        ) : (
          <span>No configuration changes</span>
        )}
        {request.actions.can_cancel && request.actions.can_decide && pending ? (
          <button type="button" className={styles.linkButton} onClick={() => setDialog("cancel")}>
            Cancel request
          </button>
        ) : null}
        {request.deployment_id ? (
          <Link {...deploymentLink(request.resource_id, request.deployment_id)} className="link">
            Open the deploy
          </Link>
        ) : null}
      </div>
      <SidePanel open={dialog === "diff"} onOpenChange={(open) => setDialog(open ? "diff" : null)} title="Configuration changes" description={title}>
        <ConfigDiff diff={request.diff} label={`Changes in request #${request.number}`} />
      </SidePanel>
      <DecisionDialogs request={request} dialog={dialog === "reject" || dialog === "cancel" ? dialog : null} onClose={() => setDialog(null)} />
    </article>
  )
}

function DecisionDialogs({ request, dialog, onClose }: { request: DeploymentRequest; dialog: "reject" | "cancel" | null; onClose: () => void }) {
  // The reason typed is kept while the dialogs are closed, and either of them takes it.
  const form = useAppForm({
    defaultValues: { comment: "" },
    onSubmit: async ({ value }) => {
      const comment = value.comment.trim()
      if (dialog === "reject") await api.post(`/deployment-requests/${request.id}/reject`, { comment })
      else await api.post(`/deployment-requests/${request.id}/cancel`, comment ? { reason: comment } : {})
      announce(dialog === "reject" ? "Request rejected" : "Request cancelled")
      form.reset()
      await refreshRequests(request)
    },
  })
  const comment = useSelector(form.store, (state) => state.values.comment)
  const [failure, setFailure] = useState<string | null>(null)
  const close = (open: boolean) => {
    if (open) return
    setFailure(null)
    onClose()
  }
  const submit = async () => {
    setFailure(null)
    try {
      return await submitDialog(form, { errorsFor: () => ({}) })
    } catch (caught) {
      setFailure(decisionError(caught))
      return false
    }
  }
  return (
    <>
      <TaskDialog
        open={dialog === "reject"}
        onOpenChange={close}
        title={`Reject request #${request.number}?`}
        description={`${requestTitle(request)}. The requester sees your reason, and nothing is deployed.`}
        submitLabel="Reject request"
        submitDisabled={!comment.trim()}
        onSubmit={submit}
      >
        <form.AppField name="comment">{(field) => <field.Text label="Reason" description="Required." maxLength={1000} required autoFocus />}</form.AppField>
        {failure ? <Notice tone="danger" title={failure} live /> : null}
      </TaskDialog>
      <TaskDialog
        open={dialog === "cancel"}
        onOpenChange={close}
        title={`Cancel request #${request.number}?`}
        description="It stops waiting for approval and is never deployed. You can ask for a new deploy any time."
        submitLabel="Cancel the request"
        onSubmit={submit}
      >
        <form.AppField name="comment">{(field) => <field.Text label="Reason (optional)" maxLength={1000} />}</form.AppField>
        {failure ? <Notice tone="danger" title={failure} live /> : null}
      </TaskDialog>
    </>
  )
}

export function actionableKey(orgId: string | undefined | null): string | null {
  return orgId ? apiKey(`/orgs/${orgId}/deployment-requests`, { state: "pending", actionable: true, limit: 200 }) : null
}

// How many requests the signed-in person can decide now (the sidebar's count).
export function useActionableCount(): number {
  const { org } = useWorkspace()
  const key = actionableKey(org?.id)
  const list = useApi<DeploymentRequestList>(key)
  usePolling(key, 60_000)
  return list.data?.items.length ?? 0
}

export function ApprovalsInboxScreen() {
  const { org } = useWorkspace()
  const navigate = useNavigate()
  const [{ view }, setFilter] = useFilters({ view: "mine" })
  const key = org
    ? view === "mine"
      ? actionableKey(org.id)
      : apiKey(`/orgs/${org.id}/deployment-requests`, view === "open" ? { state: "pending,approved", limit: 100 } : { limit: 50 })
    : null
  const list = useApi<DeploymentRequestList>(key)
  usePolling(key, 20_000)
  const items = list.data?.items ?? []
  return (
    <>
      <PageHeader title="Approvals" trail={[{ label: "Projects", link: linkTo({ to: "/projects" }) }]} description="Deploys and rollbacks into protected environments wait here until someone approves them." />
      <div className={styles.stack}>
        <Segmented
          aria-label="Show"
          value={view}
          onValueChange={(value) => setFilter("view", value === "open" || value === "recent" ? value : "mine")}
          options={[
            { value: "mine", label: "Needs your decision" },
            { value: "open", label: "All open" },
            { value: "recent", label: "Recent" },
          ]}
        />
        {list.error && !list.data ? (
          <LoadError error={list.error} onRetry={() => list.reload()} what="approvals" />
        ) : !list.data ? (
          <SkeletonLines lines={6} label="Loading approvals…" />
        ) : items.length === 0 ? (
          <EmptyState id="approvals-empty" title={view === "mine" ? "Nothing needs your decision" : "No requests"} action={{ label: "Go to Projects", onAction: () => navigate({ to: "/projects" }) }}>
            {view === "mine" ? "Requests you can approve will appear here." : "Deploys into protected environments will appear here as requests."}
          </EmptyState>
        ) : (
          <ul className={styles.list} aria-label="Deployment requests">
            {items.map((request) => (
              <li key={request.id}>
                <RequestCard request={request} level={2} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  )
}

export function RequestScreen({ requestId }: { requestId: string }) {
  const key = `/deployment-requests/${requestId}`
  const detail = useApi<DeploymentRequest>(key)
  const request = detail.data
  usePolling(request && (request.state === "pending" || request.state === "approved") ? key : null, 15_000)
  const project = useApi<{ project: { id: string; name: string } }>(request ? `/projects/${request.project_id}` : null)
  const trail = [{ label: "Projects", link: linkTo({ to: "/projects" }) }, { label: "Approvals", link: approvalsLink }]

  if (!request) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title={missing ? "Request not found" : "Deployment request"} trail={trail} />
        {missing ? (
          <Notice title="This request doesn’t exist, or you don’t have access to it." />
        ) : detail.error ? (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="the request" />
        ) : (
          <SkeletonLines lines={6} label="Loading the request…" />
        )}
      </>
    )
  }
  const status = requestStatus(request)
  const origin = request.origin
  return (
    <>
      <PageHeader
        title={`Request #${request.number}`}
        crumb={`#${request.number}`}
        trail={trail}
        status={<Status tone={status.tone} label={status.label} />}
        meta={
          <>
            <span>
              <Link {...resourceLink(request.resource_id)} className="link">
                {request.resource_name}
              </Link>{" "}
              in {request.environment_name}
            </span>
            {project.data ? <span className="hide-narrow">{project.data.project.name}</span> : null}
          </>
        }
      />
      <div className={styles.stack}>
        <RequestCard request={request} emphasis linked={false} level={2} />
        <Section id="request-details" title="Details">
          <DetailList
            termWidth="10rem"
            items={[
              { term: "Trigger", value: request.trigger === "rollback" ? "Rollback" : "Deploy" },
              { term: "Requested", value: `${formatDateTime(request.created_at)} by ${requester(request)}` },
              ...(origin
                ? [
                    {
                      term: "From GitHub",
                      value: (
                        <span>
                          {originLabel(origin)} in{" "}
                          <a className="link" href={`${githubWeb(origin.web_url)}/${origin.repository}`} target="_blank" rel="noreferrer">
                            {origin.repository}
                          </a>
                          {origin.actor ? ` by ${origin.actor}` : ""}
                        </span>
                      ),
                    },
                  ]
                : []),
              { term: "Runs", value: <WhatRuns request={request} /> },
              { term: "Copies", value: String(request.replicas) },
              ...(request.override_freeze ? [{ term: "Deploy freeze", value: "Asked to override it" }] : []),
              { term: request.state === "pending" ? "Expires" : "Was open until", value: formatDateTime(request.expires_at) },
              ...(request.superseded_by ? [{ term: "Replaced by", value: <Link {...requestLink(request.superseded_by)} className="link">the newer request</Link> }] : []),
            ]}
          />
        </Section>
        <Section id="request-decisions" title="Decisions">
          {request.decisions.length === 0 ? (
            <p className={styles.muted}>Nobody has decided yet.</p>
          ) : (
            <ul className={styles.decisions} aria-label="Decisions">
              {request.decisions.map((decision) => (
                <li key={`${decision.user_id}-${decision.created_at}`}>
                  <Status tone={decision.decision === "approve" ? "success" : "danger"} label={decision.decision === "approve" ? "Approved" : "Rejected"} />
                  <span>{decision.user_label}</span>
                  <span className={styles.muted}>{formatRelative(decision.created_at)}</span>
                  {decision.comment ? <span className={styles.comment}>“{decision.comment}”</span> : null}
                </li>
              ))}
            </ul>
          )}
        </Section>
        {request.base_deployment_id ? (
          <Section id="request-diff" title="Configuration changes" description="Compared with the version running when it was requested.">
            <ConfigDiff diff={request.diff} label={`Changes in request #${request.number}`} />
          </Section>
        ) : (
          <Section id="request-diff" title="Configuration" description="This is the first version, so nothing is running yet.">
            <details className={styles.disclosure}>
              <summary>Show the full configuration</summary>
              <ConfigDiff diff={request.diff} label={`Configuration of request #${request.number}`} />
            </details>
          </Section>
        )}
      </div>
    </>
  )
}

// Open requests of one resource, for its Overview and Deployments tabs ("Waiting for approval").
export function ResourceRequests({ orgId, resourceId }: { orgId: string; resourceId: string }) {
  const key = apiKey(`/orgs/${orgId}/deployment-requests`, { resource_id: resourceId, state: "pending,approved", limit: 10 })
  const list = useApi<DeploymentRequestList>(key)
  usePolling(key, 20_000)
  const items = useMemo(() => list.data?.items ?? [], [list.data])
  if (items.length === 0) return null
  return (
    <Section id="waiting-for-approval" title="Waiting for approval">
      <ul className={styles.list} aria-label="Open deployment requests">
        {items.map((request) => (
          <li key={request.id}>
            <RequestCard request={request} />
          </li>
        ))}
      </ul>
    </Section>
  )
}

// Open requests of a project, above its Activity feed.
export function projectRequestsKey(orgId: string, projectId: string): string {
  return apiKey(`/orgs/${orgId}/deployment-requests`, { project_id: projectId, state: "pending", limit: 20 })
}

export function ProjectRequests({ orgId, projectId, id = "project-approvals" }: { orgId: string; projectId: string; id?: string }) {
  const key = projectRequestsKey(orgId, projectId)
  const list = useApi<DeploymentRequestList>(key)
  usePolling(key, 30_000)
  const items = list.data?.items ?? []
  if (items.length === 0) return null
  return (
    <Section id={id} title="Waiting for approval">
      <ul className={styles.list} aria-label="Deployment requests in this project">
        {items.map((request) => (
          <li key={request.id}>
            <RequestCard request={request} />
          </li>
        ))}
      </ul>
    </Section>
  )
}
