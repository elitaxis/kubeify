import { createFileRoute, Outlet } from "@tanstack/react-router"
import { AuthLayout } from "@/features/auth/auth-layout"
import { refreshSession } from "@/lib/session"

export const Route = createFileRoute("/_auth")({
  // Coming here from inside the app: the session may have ended, or begun in another tab. On a direct visit the
  // screens ask for it themselves.
  beforeLoad: ({ cause, preload, context }) => {
    if (cause === "enter" && !preload && typeof window !== "undefined") void refreshSession(context.queryClient)
  },
  component: () => (
    <AuthLayout>
      <Outlet />
    </AuthLayout>
  ),
})
