"use client"

import { useWorkspace } from "@/lib/workspace"

export interface ServerAccess {
  // Join tokens, renaming, labels, removal, mesh and firewall status.
  canManage: boolean
  loading: boolean
}

export const MANAGE_REASON = "Only instance admins can change servers."

// The effective permission from /me/permissions, never the session's admin flag: what the API
// allows is what the page offers. Nothing is offered until the permissions have loaded.
export function useServerAccess(): ServerAccess {
  const { permissions } = useWorkspace()
  return {
    canManage: permissions.data?.instance_permissions.includes("instance:servers") ?? false,
    loading: permissions.loading,
  }
}
