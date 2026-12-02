"use client"

import { createContext, use, useCallback, useMemo, useSyncExternalStore, type ReactNode } from "react"
import type { ItemList, MyPermissions, Org, Project } from "./api/types"
import { apiKey, useApi } from "./data"
import { useSignedInUser } from "./session"

const ORG_KEY = "kubeify-org"

export interface Permissions {
  // True only once the permissions have loaded and include `permission`.
  can: (permission: string) => boolean
  loading: boolean
  data: MyPermissions | undefined
}

interface WorkspaceValue {
  orgs: Org[]
  org: Org | null
  orgsLoading: boolean
  orgsError: unknown
  selectOrg: (id: string) => void
  permissions: Permissions
  projects: Project[]
  projectsLoading: boolean
  projectsError: unknown
  instanceAdmin: boolean
}

const WorkspaceContext = createContext<WorkspaceValue | null>(null)

function readStoredOrg(): string | null {
  try {
    return localStorage.getItem(ORG_KEY)
  } catch {
    return null
  }
}

const orgListeners = new Set<() => void>()

function subscribeStoredOrg(listener: () => void) {
  orgListeners.add(listener)
  window.addEventListener("storage", listener)
  return () => {
    orgListeners.delete(listener)
    window.removeEventListener("storage", listener)
  }
}

export function permissionsKey(scope: { orgId?: string | null; projectId?: string | null; environmentId?: string | null }): string | null {
  if (!scope.orgId) return null
  return apiKey("/me/permissions", { org_id: scope.orgId, project_id: scope.projectId, environment_id: scope.environmentId })
}

export function usePermissions(scope: { orgId?: string | null; projectId?: string | null; environmentId?: string | null }): Permissions {
  const { data, loading } = useApi<MyPermissions>(permissionsKey(scope))
  return useMemo(() => {
    const granted = new Set(data?.permissions ?? [])
    return { can: (permission: string) => granted.has(permission), loading: loading && !data, data }
  }, [data, loading])
}

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const user = useSignedInUser()
  const orgList = useApi<ItemList<Org>>("/orgs")
  const orgs = useMemo(() => orgList.data?.items ?? [], [orgList.data])
  const chosen = useSyncExternalStore(subscribeStoredOrg, readStoredOrg, () => null)

  const org = useMemo(
    () => orgs.find((item) => item.id === chosen) ?? orgs.find((item) => item.is_default) ?? orgs[0] ?? null,
    [orgs, chosen],
  )

  const selectOrg = useCallback((id: string) => {
    try {
      localStorage.setItem(ORG_KEY, id)
    } catch {
      // Storage can be blocked in private windows; the default org stays selected then.
    }
    for (const listener of orgListeners) listener()
  }, [])

  const permissions = usePermissions({ orgId: org?.id })
  const projectList = useApi<ItemList<Project>>(org ? `/orgs/${org.id}/projects` : null)

  const value = useMemo<WorkspaceValue>(
    () => ({
      orgs,
      org,
      orgsLoading: orgList.loading && !orgList.data,
      orgsError: orgList.error,
      selectOrg,
      permissions,
      projects: projectList.data?.items ?? [],
      projectsLoading: projectList.loading && !projectList.data,
      projectsError: projectList.error,
      instanceAdmin: user.instance_admin,
    }),
    [orgs, org, orgList.loading, orgList.data, orgList.error, selectOrg, permissions, projectList.data, projectList.loading, projectList.error, user.instance_admin],
  )
  return <WorkspaceContext value={value}>{children}</WorkspaceContext>
}

export function useWorkspace(): WorkspaceValue {
  const value = use(WorkspaceContext)
  if (!value) throw new Error("useWorkspace needs a WorkspaceProvider above it.")
  return value
}
