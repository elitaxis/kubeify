import type { ReactNode } from "react"
import { ToastViewport } from "@/components/ui/toast"
import { AuthFrame } from "./auth-frame"

export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <>
      <AuthFrame>{children}</AuthFrame>
      <ToastViewport />
    </>
  )
}
