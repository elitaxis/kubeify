import { useNavigate } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { EmptyState } from "@/components/ui/empty-state"
import { PageHeader } from "@/components/ui/page-header"
import { activityEntry } from "@/features/activity/model"
import { attentionKey } from "@/features/attention/model"
import { useAttention } from "@/features/attention/use-attention"
import type { BackupList } from "@/features/backups/model"
import { CLUSTERS_KEY } from "@/features/clusters/model"
import { NewProjectDialog } from "@/features/projects/new-project-dialog"
import { addServerLink } from "@/features/servers/add-intent"
import { isBuildServer } from "@/features/servers/model"
import { LoadError } from "@/features/shared/load-error"
import { ApiError } from "@/lib/api"
import type { ActivityPage, Cluster, Server, VersionResponse } from "@/lib/api/types"
import { apiKey, invalidate, useApi, useApiMany, usePolling } from "@/lib/data"
import { linkTo } from "@/lib/links"
import { useWorkspace } from "@/lib/workspace"
import { useNow } from "@/lib/clock"
import { hasApps } from "./next-step"
import { OverviewView, type OverviewDeploy } from "./overview-view"

// Recent deploys come from the projects' own feeds (there is no org-wide one): the few projects deployed most
// recently, a handful of events each.
const DEPLOY_PROJECTS = 6
const DEPLOY_EVENTS = 5

export function OverviewScreen() {
  const navigate = useNavigate()
  const { org, orgsLoading, orgsError, permissions, projects, projectsLoading: projectListLoading, projectsError } = useWorkspace()
  const [creating, setCreating] = useState(false)
  // Until the organization is known there's no project list to load, which isn't the same as having no projects.
  const projectsLoading = orgsLoading || projectListLoading
  const projectsFailed = Boolean(projectsError) && projects.length === 0
  const now = useNow(60_000)
  const { entries, loading: attentionLoading, error: attentionError, updatedAt: attentionAt } = useAttention()
  const instancePermissions = permissions.data?.instance_permissions ?? []
  const canAddServer = instancePermissions.includes("instance:servers")
  // An org-wide grant in any organization can read the pool. GET /servers decides if a narrower grant qualifies.
  const poolRead = canAddServer || permissions.data?.held_anywhere.includes("server:read")

  // The project list carries each project's status; keep it fresh while the overview is open.
  usePolling(org ? `/orgs/${org.id}/projects` : null, 30_000)

  const serverList = useApi<Server[]>(poolRead ? "/servers" : null)
  usePolling(poolRead ? "/servers" : null, 30_000)
  const poolVisible = poolRead && !(serverList.error instanceof ApiError && serverList.error.status === 403)
  const servers = orgsLoading || permissions.loading ? undefined : poolVisible ? serverList.data?.filter((server) => !server.removed_at) : null

  // An imported cluster can run apps without a server in this pool.
  const checkClusters = !projectsLoading && !projectsFailed && !hasApps(projects) && servers?.every(isBuildServer)
  const clusters = useApi<Cluster[]>(checkClusters ? CLUSTERS_KEY : null)

  const backupsKey = org ? apiKey(`/orgs/${org.id}/backups`, { limit: 6 }) : null
  const backups = useApi<BackupList>(backupsKey)
  usePolling(backupsKey, 60_000)

  const version = useApi<VersionResponse>("/version")

  const recent = useMemo(
    () =>
      [...projects]
        .filter((project) => project.summary?.last_deployed_at || (project.summary?.failed ?? 0) > 0 || (project.summary?.deploying ?? 0) > 0)
        .sort((a, b) => (b.summary?.last_deployed_at ?? "").localeCompare(a.summary?.last_deployed_at ?? ""))
        .slice(0, DEPLOY_PROJECTS),
    [projects],
  )
  const feedKeys = useMemo(() => recent.map((project) => apiKey(`/projects/${project.id}/activity`, { kind: "deploys", limit: DEPLOY_EVENTS })), [recent])
  const feeds = useApiMany<ActivityPage>(feedKeys)
  const failedFeeds = feedKeys.filter((key) => feeds.get(key)?.error && !feeds.get(key)?.data)
  const feedsLoading = projectsLoading || feedKeys.some((key) => !feeds.get(key)?.data && !feeds.get(key)?.error)
  const deploys = useMemo<OverviewDeploy[] | undefined>(() => {
    if (feedsLoading) return undefined
    return recent
      .flatMap((project, index) =>
        (feeds.get(feedKeys[index]!)?.data?.items ?? [])
          .filter((event) => event.action.startsWith("deployment."))
          .map((event) => {
            const entry = activityEntry(event, project.id, [], "")
            return {
              id: event.id,
              tone: entry.tone,
              text: (
                <>
                  {entry.actor} {entry.action}
                </>
              ),
              project: project.name,
              projectLink: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }),
              detail: entry.detail,
              at: event.occurred_at,
            }
          }),
      )
      .sort((a, b) => b.at.localeCompare(a.at))
  }, [feeds, feedKeys, recent, feedsLoading])

  if (!orgsLoading && !org) {
    return (
      <>
        <PageHeader title="Overview" />
        {orgsError ? (
          <LoadError error={orgsError} onRetry={() => invalidate("/orgs")} what="your organizations" />
        ) : (
          <EmptyState id="no-org" title="You’re not in an organization yet">
            Ask a Kubeify admin to invite you to one.
          </EmptyState>
        )}
      </>
    )
  }

  return (
    <>
      <OverviewView
        attention={entries}
        attentionLoading={orgsLoading || attentionLoading}
        failures={{
          attention: org && attentionError && !attentionAt ? { error: attentionError, onRetry: () => void invalidate(attentionKey(org.id)) } : undefined,
          projects: org && projectsFailed ? { error: projectsError, onRetry: () => void invalidate(`/orgs/${org.id}/projects`) } : undefined,
          servers: poolVisible && serverList.error && !serverList.data ? { error: serverList.error, onRetry: () => serverList.reload() } : undefined,
          deploys: failedFeeds.length ? { error: feeds.get(failedFeeds[0]!)?.error, onRetry: () => void invalidate(...failedFeeds) } : undefined,
          clusters: clusters.error && !clusters.data ? { error: clusters.error, onRetry: clusters.reload } : undefined,
          version: version.error && !version.data ? { error: version.error, onRetry: version.reload } : undefined,
          backups: backups.error && !backups.data ? { error: backups.error, onRetry: () => backups.reload() } : undefined,
        }}
        projects={projectsLoading || projectsFailed ? undefined : projects}
        deploys={deploys}
        servers={servers}
        backups={backups.data?.items}
        version={version.data?.version}
        instanceUpdates={instancePermissions.includes("instance:update")}
        now={now}
        nextStepReady={Boolean(permissions.data) && (!checkClusters || Boolean(clusters.data))}
        needsServer={checkClusters && clusters.data?.length === 0}
        onNewProject={permissions.can("project:create") ? () => setCreating(true) : undefined}
        addServerLink={canAddServer ? addServerLink() : undefined}
        canAddApps={permissions.can("resource:create")}
      />
      {org ? <NewProjectDialog orgId={org.id} open={creating} onOpenChange={setCreating} onCreated={(project) => navigate({ to: "/projects/$projectId", params: { projectId: project.id } })} /> : null}
    </>
  )
}
