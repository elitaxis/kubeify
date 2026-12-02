"use client"

import type { ReactNode } from "react"
import { Notice } from "@/components/ui/notice"
import { useWorkspace } from "@/lib/workspace"

// Instance settings are for instance admins; others see why instead of a broken page.
export function RequireInstanceAdmin({ children }: { children: ReactNode }) {
  const { instanceAdmin } = useWorkspace()
  if (!instanceAdmin) return <Notice title="Only instance admins can see this." />
  return children
}
