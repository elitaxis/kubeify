"use client"

import type { ReactNode } from "react"
import { ToastViewport } from "@/components/ui/toast"
import { SessionProvider } from "@/lib/session"
import { AuthFrame } from "./auth-frame"

export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <SessionProvider>
      <AuthFrame>{children}</AuthFrame>
      <ToastViewport />
    </SessionProvider>
  )
}
