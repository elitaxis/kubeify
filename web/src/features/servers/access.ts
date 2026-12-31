import { useWorkspace } from "@/lib/workspace"

export interface ServerAccess {
  // Join tokens, renaming, labels, removal, mesh and firewall status.
  canManage: boolean
  // Kubeify's own updates, and what they wait for.
  canUpdate: boolean
  loading: boolean
}

export const MANAGE_REASON = "Only Kubeify admins can change servers."

// The effective permission from /me/permissions, never the session's admin flag: what the API
// allows is what the page offers. Nothing is offered until the permissions have loaded.
export function useServerAccess(): ServerAccess {
  const { permissions } = useWorkspace()
  return {
    canManage: permissions.data?.instance_permissions.includes("instance:servers") ?? false,
    canUpdate: permissions.data?.instance_permissions.includes("instance:update") ?? false,
    loading: permissions.loading,
  }
}
