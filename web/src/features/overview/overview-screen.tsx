"use client"

import type { Route } from "next"
import { useMemo } from "react"
import { PageHeader } from "@/components/ui/page-header"
import { activityEntry } from "@/features/activity/model"
import { useAttention } from "@/features/attention/use-attention"
import type { BackupList } from "@/features/backups/model"
import { addServerHref } from "@/features/servers/add-intent"
import type { ActivityPage, Server, VersionResponse } from "@/lib/api/types"
import { apiKey, useApi, useApiMany, useNow, usePolling } from "@/lib/data"
import { useWorkspace } from "@/lib/workspace"
import { OverviewView, type OverviewDeploy } from "./overview-view"

// Recent deploys come from the projects' own feeds (there is no org-wide one): the few projects deployed most
// recently, a handful of events each.
const DEPLOY_PROJECTS = 6
const DEPLOY_EVENTS = 5

export function OverviewScreen() {
  const { org, permissions, projects, projectsLoading } = useWorkspace()
  const now = useNow(60_000)
  const { entries, loading: attentionLoading } = useAttention()
  const instancePermissions = permissions.data?.instance_permissions ?? []
  // The pool is readable with instance:servers or an org-wide server:read (as GET /servers checks).
  const poolRead = instancePermissions.includes("instance:servers") || permissions.can("server:read")
  const canAddServer = instancePermissions.includes("instance:servers")

  // The project list carries each project's status; keep it fresh while the overview is open.
  usePolling(org ? `/orgs/${org.id}/projects` : null, 30_000)

  const serverList = useApi<Server[]>(poolRead ? "/servers" : null)
  usePolling(poolRead ? "/servers" : null, 30_000)
  const servers = permissions.loading ? undefined : poolRead ? serverList.data?.filter((server) => !server.removed_at) : null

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
              at: event.occurred_at,
            }
          }),
      )
      .sort((a, b) => b.at.localeCompare(a.at))
  }, [feeds, feedKeys, recent, feedsLoading])

  return (
    <>
      <PageHeader title="Overview" />
      <OverviewView
        attention={entries}
        attentionLoading={attentionLoading}
        projects={projectsLoading ? undefined : projects}
        deploys={deploys}
        servers={servers}
        backups={backups.data?.items ?? (backups.error ? [] : undefined)}
        version={version.data?.version}
        instanceUpdates={instancePermissions.includes("instance:update")}
        now={now}
        newProjectHref={permissions.can("project:create") ? ("/projects" as Route) : undefined}
        addServerHref={canAddServer ? addServerHref() : undefined}
      />
    </>
  )
}
