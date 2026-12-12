"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { ConfirmDialog } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { ReleaseDialog } from "@/features/deploy-controls/trigger"
import { ConfigDiff } from "@/features/resources/config-diff"
import { api, type ChatAction, type Deployment, type DeployPreview, type ProjectDetail, type Resource } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { invalidate } from "@/lib/data"
import { usePermissions, useWorkspace } from "@/lib/workspace"

const operations = {
  deploy: { label: "Deploy", description: "Deploy the saved configuration." },
  restart: { label: "Restart", description: "Traffic may be interrupted while the resource restarts." },
  start: { label: "Start", description: "Start the resource with its current configuration." },
  stop: { label: "Stop", description: "Traffic stops until you start the resource again." },
}

interface Review {
  resource: Resource
  project: ProjectDetail
  preview?: DeployPreview
}

// Resolve the real target and dry run when the person asks to review a suggestion. Keep that snapshot
// while the dialog is open, including while a successful deploy refreshes the resource cache.
export function ActionReview({ action, proposalId }: { action: ChatAction; proposalId: string }) {
  const { org } = useWorkspace()
  const [checking, setChecking] = useState(false)
  const [review, setReview] = useState<Review>()
  const [result, setResult] = useState<string>()
  const resource = review?.resource
  const perms = usePermissions({ orgId: resource?.org_id, projectId: resource?.project_id, environmentId: resource?.environment_id })
  if (!Object.hasOwn(operations, action.operation)) return null
  if (result) return <Status tone="success" label={result} />

  const key = `/resources/${action.resource_id}`
  const deploy = action.operation === "deploy"
  const { label, description } = operations[action.operation]

  async function check() {
    setChecking(true)
    try {
      const target = await api.get<Resource>(key)
      if (target.org_id !== org?.id) return notify.error("This resource is outside the current organization.")
      const [project, preview] = await Promise.all([
        api.get<ProjectDetail>(`/projects/${target.project_id}`),
        deploy ? api.get<DeployPreview>(`${key}/deploy/preview`) : undefined,
      ])
      setReview({ resource: target, project, preview })
    } catch (error) {
      notify.error("Couldn’t check the resource", { description: errorMessage(error) })
    } finally {
      setChecking(false)
    }
  }

  function dialog({ project, resource, preview }: Review) {
    const close = () => setReview(undefined)
    const environment = project.environments.find((env) => env.id === resource.environment_id)
    const stale = deploy && (preview?.current_deployment_id ?? null) !== (resource.release?.current?.deployment_id ?? null)
    if (perms.loading) return <Status live tone="progress" label="Checking permissions…" />
    if (!environment || stale || !perms.can(deploy ? "deploy:create" : "resource:operate")) {
      return (
        <Notice tone="warning" title="This action is unavailable" live action={<Button onClick={close}>Dismiss</Button>}>
          Check the resource and your current permissions.
        </Notice>
      )
    }
    const title = `${label} ${resource.name}?`
    const target = `${project.project.name} / ${environment.name}. ${description}`
    if (deploy) {
      return (
        <ReleaseDialog
          open onOpenChange={close} resource={resource} environment={environment} perms={perms}
          action={{ path: "deploy", body: { idempotency_key: proposalId } }} title={title} description={target} submitLabel={label}
          started={(deployment) => `Deploy #${deployment.number} started`}
        >
          {preview?.commit_error ? <Notice tone="warning" title="Couldn’t check the latest commit">{preview.commit_error}</Notice> : null}
          <ConfigDiff diff={preview?.diff} label="Changes to deploy" />
        </ReleaseDialog>
      )
    }
    return (
      <ConfirmDialog
        open onOpenChange={close} title={title} description={target} confirmLabel={label}
        tone={action.operation === "stop" ? "danger" : "default"}
        onConfirm={async () => {
          const deployment = await api.post<Deployment>(`${key}/${action.operation}`, { idempotency_key: proposalId })
          setResult(`${label} requested for ${resource.name} (#${deployment.number})`)
          await invalidate(key, `/environments/${resource.environment_id}/resources`)
        }}
      />
    )
  }

  return (
    <div data-agent-hidden="">
      <Button disabled={checking} aria-busy={checking || undefined} onClick={() => void check()}>Review {action.operation} of {action.resource_name}</Button>
      {review ? dialog(review) : null}
    </div>
  )
}
