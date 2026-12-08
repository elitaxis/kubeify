"use client"

import { Plus } from "lucide-react"
import type { Route } from "next"
import { useRouter, useSearchParams } from "next/navigation"
import { useCallback, useEffect, useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { EmptyState } from "@/components/ui/empty-state"
import { SearchInput, Segmented } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Status } from "@/components/ui/status"
import { LoadError } from "@/features/shared/load-error"
import { ApiError } from "@/lib/api"
import type { Server } from "@/lib/api/types"
import { useApi, useNow, usePolling } from "@/lib/data"
import { plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import shared from "@/features/shared/screens.module.css"
import { MANAGE_REASON, useServerAccess } from "./access"
import { addServerPurpose, requestAddServer, useAddServerIntent, type AddServerOptions } from "./add-intent"
import { AddServerDialog } from "./add-server-dialog"
import { JoinTokensSection } from "./join-tokens"
import { POLL_MS, serverStatus, type ServerPurpose } from "./model"
import { UpdatedAgo } from "./parts"
import { ServersTable } from "./servers-table"
import styles from "./servers.module.css"
import { ClusterDialogs, ClustersSection, useClusters, type ClusterDialog } from "@/features/clusters/clusters-section"

export const SERVERS_KEY = "/servers"
const REMOVED_KEY = "/servers?include_removed=true"

export function isForbidden(error: unknown): boolean {
  return error instanceof ApiError && error.status === 403
}

export function ServersScreen() {
  const { canManage } = useServerAccess()
  const permissionsLoaded = Boolean(useWorkspace().permissions.data)
  const router = useRouter()
  const linkedPurpose = addServerPurpose(useSearchParams().get("add"))
  const [view, setView] = useState<"current" | "removed">("current")
  const [query, setQuery] = useState("")
  const [adding, setAdding] = useState(false)
  const [addPurpose, setAddPurpose] = useState<ServerPurpose>("apps")
  const [clusterDialog, setClusterDialog] = useState<ClusterDialog | null>(null)
  const clusters = useClusters()
  const now = useNow(5000)
  useAddServerIntent(
    useCallback((options: AddServerOptions) => {
      setAddPurpose(options.purpose ?? "apps")
      setAdding(true)
    }, []),
    canManage,
  )
  // `?add=1` (addServerHref) opens the dialog once and leaves the page's plain address in its place.
  useEffect(() => {
    // Before the org is known the permissions aren't even requested, so wait for their answer, not just "not loading".
    if (!linkedPurpose || !permissionsLoaded) return
    if (canManage) requestAddServer({ purpose: linkedPurpose })
    router.replace("/servers" as Route, { scroll: false })
  }, [linkedPurpose, permissionsLoaded, canManage, router])
  const openAdd = () => {
    setAddPurpose("apps")
    setAdding(true)
  }

  const list = useApi<Server[]>(SERVERS_KEY)
  usePolling(SERVERS_KEY, POLL_MS)
  const removedList = useApi<Server[]>(view === "removed" ? REMOVED_KEY : null)

  const servers = useMemo(() => list.data ?? [], [list.data])
  const removed = useMemo(() => (removedList.data ?? []).filter((server) => server.removed_at), [removedList.data])

  const rows = useMemo(() => {
    const source = view === "removed" ? removed : servers
    const needle = query.trim().toLowerCase()
    if (!needle) return source
    return source.filter((server) =>
      [server.name, server.hostname, server.os_id, ...Object.entries(server.labels).map(([key, value]) => `${key}=${value}`)].join(" ").toLowerCase().includes(needle),
    )
  }, [servers, removed, view, query])

  const needsLook = servers.filter((server) => serverStatus(server, now).rank <= 1).length
  const loading = list.loading && !list.data
  const forbidden = isForbidden(list.error)
  const empty = !loading && !list.error && servers.length === 0 && view === "current"

  // No clusters (a Docker-only install): Kubernetes stays out of the page until someone asks for it here.
  const noClusters = Boolean(clusters.data && clusters.data.length === 0)
  const addServer = canManage ? (
    <>
      {noClusters ? (
        <ActionMenu
          label="More actions"
          items={[
            { id: "create-cluster", label: "Create a Kubernetes cluster…", onSelect: () => setClusterDialog("create") },
            { id: "import-cluster", label: "Import a Kubernetes cluster…", onSelect: () => setClusterDialog("import") },
          ]}
        />
      ) : null}
      <Button variant="primary" onClick={openAdd}>
        <Plus aria-hidden="true" />
        Add server
      </Button>
    </>
  ) : null

  return (
    <>
      <PageHeader
        title="Servers"
        meta={
          list.data && servers.length > 0 ? (
            <>
              <span>{plural(servers.length, "server")}</span>
              {needsLook > 0 ? (
                <span>
                  <Status tone="warning" label={`${needsLook} need${needsLook === 1 ? "s" : ""} a look`} />
                </span>
              ) : null}
              <UpdatedAgo at={list.updatedAt} failed={Boolean(list.error)} />
            </>
          ) : undefined
        }
        actions={empty ? undefined : addServer}
      />
      {forbidden ? (
        <Notice tone="idle" title="You can’t see the server pool">
          Ask an org admin for a role with server access.
        </Notice>
      ) : list.error && !list.data ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="servers" />
      ) : empty && !canManage ? (
        <EmptyState id="servers-empty" title="No servers yet" action={{ label: "Add server", unavailableReason: MANAGE_REASON }}>
          Servers run your apps and databases.
        </EmptyState>
      ) : (
        <div className={styles.blocks}>
          {empty ? (
            <EmptyState id="servers-empty" title="No servers yet" action={{ label: "Add server", onAction: openAdd }}>
              Run one command on a Linux server with Docker to connect it.
            </EmptyState>
          ) : (
            <div>
              <div className={shared.toolbar}>
                <SearchInput className={shared.filter} aria-label="Filter servers" placeholder="Filter servers" value={query} onValueChange={(value: string) => setQuery(value)} name="filter" />
                <Segmented
                  aria-label="Show"
                  value={view}
                  onValueChange={(value) => setView(value === "removed" ? "removed" : "current")}
                  options={[
                    { value: "current", label: "Current" },
                    { value: "removed", label: "Removed" },
                  ]}
                />
              </div>
              {view === "removed" && removedList.error ? (
                <LoadError error={removedList.error} onRetry={() => removedList.reload()} what="removed servers" />
              ) : (
                <ServersTable
                  servers={rows}
                  now={now}
                  removed={view === "removed"}
                  loading={view === "removed" ? removedList.loading && !removedList.data : loading}
                  empty={query ? "No servers match this filter." : view === "removed" ? "No removed servers." : "No servers yet."}
                />
              )}
            </div>
          )}
          {view === "current" ? <ClustersSection list={clusters} canManage={canManage} onDialog={setClusterDialog} /> : null}
          {canManage ? <JoinTokensSection /> : null}
        </div>
      )}
      {canManage ? <AddServerDialog key={addPurpose} defaultPurpose={addPurpose} open={adding} onOpenChange={setAdding} /> : null}
      {canManage ? <ClusterDialogs dialog={clusterDialog} onDialogChange={setClusterDialog} servers={servers} /> : null}
    </>
  )
}
