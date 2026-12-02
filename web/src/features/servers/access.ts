"use client"

import { useWorkspace } from "@/lib/workspace"

export interface ServerAccess {
  // Join tokens, renaming, labels, removal, mesh and firewall status.
  canManage: boolean
  loading: boolean
}

export const MANAGE_REASON = "Only instance admins can change servers."

export function useServerAccess(): ServerAccess {
  const { permissions, instanceAdmin } = useWorkspace()
  const instance = permissions.data?.instance_permissions
  return {
    canManage: instance ? instance.includes("instance:servers") : instanceAdmin,
    loading: permissions.loading,
  }
}
